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
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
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
    hmac_sha256_slices, is_valid_tls13_server_cert_verify_preimage, verify_ed25519_strict_bytes,
    zeroize_with_fence,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::oracle::{BlindTokenBucket, DEFAULT_BLIND_ORACLE_BURST, DEFAULT_BLIND_ORACLE_RPS};

pub const MAX_FROST_KEYS: usize = 32;
pub const MAX_PENDING_FROST_NONCES: usize = 2_048;
pub const FROST_NONCE_TTL: Duration = Duration::from_secs(30);
pub const MAX_PENDING_DKG_SESSIONS: usize = 16;
pub const FROST_DKG_TTL: Duration = Duration::from_secs(60);
pub const MAX_FROST_MESSAGE_BYTES: usize = 64 * 1024;
pub const MAX_EDGE_BUNDLE_JSON_BYTES: usize = 1024 * 1024;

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
    if max_signers == 0
        || max_signers > FROST_MAX_SIGNERS
        || threshold == 0
        || threshold > max_signers
    {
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
            return Err(
                "all tokens must belong to the same key_id, quorum, and group_pubkey".to_string(),
            );
        }
    }

    let mut r1_secrets = Vec::with_capacity(max_signers as usize);
    let mut r1_pkgs = Vec::with_capacity(max_signers as usize);
    for id in 1..=max_signers {
        let (sec, pkg) =
            frost_refresh_round1(id, threshold, max_signers).map_err(|e| e.to_string())?;
        r1_secrets.push(sec);
        r1_pkgs.push(pkg);
    }

    let mut all_r2 = Vec::new();
    for sec in &r1_secrets {
        all_r2.extend(frost_dkg_round2_shares(sec).map_err(|e| e.to_string())?);
    }

    let mut verifying_shares = Vec::with_capacity(max_signers as usize);
    let mut node_tokens = Vec::with_capacity(max_signers as usize);

    for (p, sec) in parsed.iter().zip(r1_secrets) {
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
        node_tokens.push((
            refreshed.node_id,
            format_frost_share_token(&key_id, &refreshed),
        ));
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
    ceremony_id: String,
    created_at: Instant,
    round2_emitted: bool,
    transport_kp: FrostDkgTransportKeypair,
    own_commitments_digest_hex: String,
    own_transport_sig_hex: String,
    verified_peer_transport_pks: BTreeMap<u16, ([u8; FROST_DKG_TRANSPORT_PK_LEN], String)>,
    secret: FrostDkgRound1Secret,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct KtMonotonicState {
    last_tree_size: u64,
    last_root_hash: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthenticatedKtStateFile {
    version: u8,
    state_seq: u64,
    kt_state: Option<KtMonotonicState>,
    smt_state: Option<KtMonotonicState>,
    #[serde(default)]
    kt_history: BTreeMap<u64, [u8; 32]>,
    #[serde(default)]
    smt_history: BTreeMap<u64, [u8; 32]>,
    hmac_sha256_hex: String,
}

const KT_STATE_FILE_VERSION: u8 = 2;
const MAX_KT_COMMITTED_HISTORY: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthenticatedKtWitnessStateFile {
    version: u8,
    state_seq: u64,
    origins: BTreeMap<String, KtMonotonicState>,
    hmac_sha256_hex: String,
}

const KT_WITNESS_STATE_FILE_VERSION: u8 = 1;

fn compute_kt_witness_state_hmac_hex(
    hmac_key: &[u8; 32],
    version: u8,
    state_seq: u64,
    origins: &BTreeMap<String, KtMonotonicState>,
) -> String {
    let mut msg = Vec::with_capacity(128 + origins.len() * 80);
    msg.extend_from_slice(b"elektrine-frost-kt-witness-state-v1\0");
    msg.push(version);
    msg.extend_from_slice(&state_seq.to_be_bytes());
    msg.extend_from_slice(&(origins.len() as u64).to_be_bytes());
    for (origin, st) in origins {
        msg.extend_from_slice(&(origin.len() as u64).to_be_bytes());
        msg.extend_from_slice(origin.as_bytes());
        msg.extend_from_slice(&st.last_tree_size.to_be_bytes());
        msg.extend_from_slice(&st.last_root_hash);
    }
    let mac = hmac_sha256_slices(hmac_key, &[&msg]);
    HEXLOWER.encode(&mac)
}

fn derive_kt_witness_state_hmac_key_from_raw(raw: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"elektrine-frost-kt-witness-state-hmac-key-v1\0");
    h.update(raw);
    Zeroizing::new(h.finalize().into())
}

fn parse_kt_witness_state_hmac_key_env() -> Option<Zeroizing<[u8; 32]>> {
    for var in [
        "MONARCH_FROST_KT_WITNESS_STATE_HMAC_KEY",
        "MONARCH_FROST_KT_STATE_HMAC_KEY",
        "MONARCH_ADMIN_API_KEY",
        "MONARCH_ORACLE_API_KEY",
    ] {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(derive_kt_witness_state_hmac_key_from_raw(trimmed.as_bytes()));
            }
        }
    }
    None
}

fn parse_kt_witness_primary_log_pubkey_env() -> Option<[u8; 32]> {
    let raw = std::env::var("MONARCH_FROST_KT_LOG_PUBKEY_HEX").ok()?;
    decode_32_hex(&raw).ok()
}

fn load_authenticated_kt_witness_states(
    path: &PathBuf,
    hmac_key: Option<&[u8; 32]>,
    require_existing: bool,
) -> Result<(BTreeMap<String, KtMonotonicState>, u64), &'static str> {
    if !path.exists() {
        if require_existing {
            return Err("kt_witness_state_file_missing_require_existing");
        }
        return Ok((BTreeMap::new(), 0));
    }
    let Some(key) = hmac_key else {
        return Err("missing_kt_witness_state_hmac_key");
    };
    let bytes = fs::read(path).map_err(|_| "kt_witness_state_read_failed")?;
    let parsed: AuthenticatedKtWitnessStateFile =
        serde_json::from_slice(&bytes).map_err(|_| "kt_witness_state_parse_failed")?;
    if parsed.version != KT_WITNESS_STATE_FILE_VERSION {
        return Err("unsupported_kt_witness_state_version");
    }
    let expected_mac = compute_kt_witness_state_hmac_hex(
        key,
        parsed.version,
        parsed.state_seq,
        &parsed.origins,
    );
    let provided = parsed.hmac_sha256_hex.trim().to_ascii_lowercase();
    if provided.len() != expected_mac.len()
        || !bool::from(provided.as_bytes().ct_eq(expected_mac.as_bytes()))
    {
        return Err("kt_witness_state_hmac_invalid");
    }
    Ok((parsed.origins, parsed.state_seq))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct EdgeCpMonotonicState {
    #[serde(default)]
    last_revision: Option<u64>,
    last_generated_at: u64,
    last_exp: u64,
    last_etag: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthenticatedEdgeCpStateFile {
    version: u8,
    state_seq: u64,
    sites: BTreeMap<u64, EdgeCpMonotonicState>,
    hmac_sha256_hex: String,
}

const EDGE_CP_STATE_FILE_VERSION: u8 = 1;

fn compute_edge_cp_state_hmac_hex(
    hmac_key: &[u8; 32],
    version: u8,
    state_seq: u64,
    sites: &BTreeMap<u64, EdgeCpMonotonicState>,
) -> String {
    let mut msg = Vec::with_capacity(128 + sites.len() * 96);
    msg.extend_from_slice(b"elektrine-frost-edge-cp-state-v1\0");
    msg.push(version);
    msg.extend_from_slice(&state_seq.to_be_bytes());
    msg.extend_from_slice(&(sites.len() as u64).to_be_bytes());
    for (site_id, st) in sites {
        msg.extend_from_slice(&site_id.to_be_bytes());
        match st.last_revision {
            Some(rev) => {
                msg.push(1);
                msg.extend_from_slice(&rev.to_be_bytes());
            }
            None => msg.push(0),
        }
        msg.extend_from_slice(&st.last_generated_at.to_be_bytes());
        msg.extend_from_slice(&st.last_exp.to_be_bytes());
        msg.extend_from_slice(&(st.last_etag.len() as u64).to_be_bytes());
        msg.extend_from_slice(st.last_etag.as_bytes());
    }
    let mac = hmac_sha256_slices(hmac_key, &[&msg]);
    HEXLOWER.encode(&mac)
}

fn derive_edge_cp_state_hmac_key_from_raw(raw: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"elektrine-frost-edge-cp-state-hmac-key-v1\0");
    h.update(raw);
    Zeroizing::new(h.finalize().into())
}

fn parse_edge_cp_state_hmac_key_env() -> Option<Zeroizing<[u8; 32]>> {
    for var in [
        "MONARCH_FROST_EDGE_CP_STATE_HMAC_KEY",
        "MONARCH_FROST_KT_STATE_HMAC_KEY",
        "MONARCH_ADMIN_API_KEY",
        "MONARCH_ORACLE_API_KEY",
    ] {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(derive_edge_cp_state_hmac_key_from_raw(trimmed.as_bytes()));
            }
        }
    }
    None
}

fn load_authenticated_edge_cp_states(
    path: &PathBuf,
    hmac_key: Option<&[u8; 32]>,
    require_existing: bool,
) -> Result<(BTreeMap<u64, EdgeCpMonotonicState>, u64), &'static str> {
    if !path.exists() {
        if require_existing {
            return Err("edge_cp_state_file_missing_require_existing");
        }
        return Ok((BTreeMap::new(), 0));
    }
    let Some(key) = hmac_key else {
        return Err("missing_edge_cp_state_hmac_key");
    };
    let bytes = fs::read(path).map_err(|_| "edge_cp_state_read_failed")?;
    let parsed: AuthenticatedEdgeCpStateFile =
        serde_json::from_slice(&bytes).map_err(|_| "edge_cp_state_parse_failed")?;
    if parsed.version != EDGE_CP_STATE_FILE_VERSION {
        return Err("unsupported_edge_cp_state_version");
    }
    let expected_mac =
        compute_edge_cp_state_hmac_hex(key, parsed.version, parsed.state_seq, &parsed.sites);
    let provided = parsed.hmac_sha256_hex.trim().to_ascii_lowercase();
    if provided.len() != expected_mac.len()
        || !bool::from(provided.as_bytes().ct_eq(expected_mac.as_bytes()))
    {
        return Err("edge_cp_state_hmac_invalid");
    }
    Ok((parsed.sites, parsed.state_seq))
}

fn compute_kt_state_hmac_hex(
    hmac_key: &[u8; 32],
    version: u8,
    state_seq: u64,
    kt_state: Option<KtMonotonicState>,
    smt_state: Option<KtMonotonicState>,
    kt_history: &BTreeMap<u64, [u8; 32]>,
    smt_history: &BTreeMap<u64, [u8; 32]>,
) -> String {
    let mut msg = Vec::with_capacity(128 + (kt_history.len() + smt_history.len()) * 40);
    msg.extend_from_slice(b"elektrine-frost-kt-state-v1\0");
    msg.push(version);
    msg.extend_from_slice(&state_seq.to_be_bytes());
    match kt_state {
        Some(s) => {
            msg.push(1);
            msg.extend_from_slice(&s.last_tree_size.to_be_bytes());
            msg.extend_from_slice(&s.last_root_hash);
        }
        None => msg.push(0),
    }
    match smt_state {
        Some(s) => {
            msg.push(1);
            msg.extend_from_slice(&s.last_tree_size.to_be_bytes());
            msg.extend_from_slice(&s.last_root_hash);
        }
        None => msg.push(0),
    }
    if version >= 2 {
        msg.extend_from_slice(&(kt_history.len() as u64).to_be_bytes());
        for (sz, root) in kt_history {
            msg.extend_from_slice(&sz.to_be_bytes());
            msg.extend_from_slice(root);
        }
        msg.extend_from_slice(&(smt_history.len() as u64).to_be_bytes());
        for (sz, root) in smt_history {
            msg.extend_from_slice(&sz.to_be_bytes());
            msg.extend_from_slice(root);
        }
    }
    let mac = hmac_sha256_slices(hmac_key, &[&msg]);
    HEXLOWER.encode(&mac)
}

fn derive_kt_state_hmac_key_from_raw(raw: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"elektrine-frost-kt-state-hmac-key-v1\0");
    h.update(raw);
    Zeroizing::new(h.finalize().into())
}

fn parse_kt_state_hmac_key_env() -> Option<Zeroizing<[u8; 32]>> {
    for var in [
        "MONARCH_FROST_KT_STATE_HMAC_KEY",
        "MONARCH_ADMIN_API_KEY",
        "MONARCH_ORACLE_API_KEY",
    ] {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(derive_kt_state_hmac_key_from_raw(trimmed.as_bytes()));
            }
        }
    }
    None
}

fn load_or_generate_dkg_identity_keypair() -> Ed25519KeyPair {
    if let Ok(seed_hex) = std::env::var("MONARCH_FROST_DKG_IDENTITY_SEED_HEX")
        && let Ok(mut seed) = decode_32_hex(&seed_hex)
    {
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed);
        zeroize_with_fence(&mut seed);
        if let Ok(kp) = kp {
            return kp;
        }
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).expect("OS CSPRNG unavailable for FROST DKG identity key");
    Ed25519KeyPair::from_seed_unchecked(&*seed).expect("valid 32-byte Ed25519 seed")
}

fn parse_dkg_peer_identities_env() -> BTreeMap<u16, [u8; 32]> {
    let mut map = BTreeMap::new();
    if let Ok(raw) = std::env::var("MONARCH_FROST_DKG_PEER_IDENTITIES") {
        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((id_str, pk_hex)) = entry.split_once(':')
                && let (Ok(nid), Ok(pk)) = (id_str.trim().parse::<u16>(), decode_32_hex(pk_hex))
                && nid > 0
            {
                map.insert(nid, pk);
            }
        }
    }
    map
}

pub fn compute_dkg_round1_commitments_digest_hex(
    commitments: &[[u8; 32]],
    pok_r: &[u8; 32],
    pok_mu: &[u8; 32],
) -> String {
    let mut h = Sha256::new();
    h.update(b"elektrine-frost-dkg-r1-v1\0");
    h.update((commitments.len() as u32).to_be_bytes());
    for c in commitments {
        h.update(c);
    }
    h.update(pok_r);
    h.update(pok_mu);
    HEXLOWER.encode(&h.finalize())
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_dkg_transport_attestation_payload(
    key_id: &str,
    ceremony_id: &str,
    node_id: u16,
    threshold: u16,
    max_signers: u16,
    refresh: bool,
    transport_pubkey_hex: &str,
    commitments_digest_hex: &str,
) -> String {
    format!(
        "elektrine-frost-dkg-transport-v1\nkey_id={}\nceremony_id={}\nnode_id={}\nthreshold={}\nmax_signers={}\nrefresh={}\ntransport_pubkey={}\ncommitments_sha256={}\n",
        key_id.trim(),
        ceremony_id.trim(),
        node_id,
        threshold,
        max_signers,
        refresh,
        transport_pubkey_hex.trim().to_ascii_lowercase(),
        commitments_digest_hex.trim().to_ascii_lowercase(),
    )
}

/// Unified mutex-protected state for `kt_log` tree-head and SMT-root monotonic
/// watermarks and bounded committed histories. Holding all four fields under a
/// single mutex makes lock-order inversion (AB-BA deadlock) structurally impossible.
struct KtLogGuardState {
    kt_state: Option<KtMonotonicState>,
    smt_state: Option<KtMonotonicState>,
    kt_history: BTreeMap<u64, [u8; 32]>,
    smt_history: BTreeMap<u64, [u8; 32]>,
}

pub struct MonarchFrostState {
    keys: RwLock<BTreeMap<String, Arc<FrostKeyShare>>>,
    nonces: Mutex<HashMap<[u8; 16], EphemeralFrostNonce>>,
    dkg_sessions: Mutex<HashMap<[u8; 16], EphemeralDkgSession>>,
    dkg_identity_kp: Ed25519KeyPair,
    dkg_peer_identities: RwLock<BTreeMap<u16, [u8; 32]>>,
    kt_log_state: Mutex<KtLogGuardState>,
    kt_witness_state: Mutex<BTreeMap<String, KtMonotonicState>>,
    kt_witness_state_seq: Mutex<u64>,
    kt_witness_state_file: Option<PathBuf>,
    kt_witness_state_hmac_key: Option<Zeroizing<[u8; 32]>>,
    kt_witness_state_corrupted: bool,
    allow_volatile_kt_witness_state: bool,
    kt_witness_primary_log_pubkey: RwLock<Option<[u8; 32]>>,
    kt_state_seq: Mutex<u64>,
    kt_state_file: Option<PathBuf>,
    kt_state_hmac_key: Option<Zeroizing<[u8; 32]>>,
    kt_state_corrupted: bool,
    allow_volatile_kt_state: bool,
    edge_cp_state: Mutex<BTreeMap<u64, EdgeCpMonotonicState>>,
    edge_cp_state_seq: Mutex<u64>,
    edge_cp_state_file: Option<PathBuf>,
    edge_cp_state_hmac_key: Option<Zeroizing<[u8; 32]>>,
    edge_cp_state_corrupted: bool,
    allow_volatile_edge_cp_state: bool,
    allowed_oracle_keys: BTreeSet<String>,
    explicit_oracle_allowlist: bool,
    allowed_dnssec_domains: BTreeSet<String>,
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

fn parse_domain_csv_env(name: &str) -> BTreeSet<String> {
    std::env::var(name)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_bool_flag_env(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

fn parse_allow_volatile_kt_state_env() -> bool {
    parse_bool_flag_env("MONARCH_FROST_ALLOW_VOLATILE_KT_STATE")
}

fn parse_allow_volatile_kt_witness_state_env() -> bool {
    parse_bool_flag_env("MONARCH_FROST_ALLOW_VOLATILE_KT_WITNESS_STATE")
}

fn parse_allow_volatile_edge_cp_state_env() -> bool {
    parse_bool_flag_env("MONARCH_FROST_ALLOW_VOLATILE_EDGE_CP_STATE")
}

fn parse_require_existing_state_env() -> bool {
    parse_bool_flag_env("MONARCH_FROST_REQUIRE_EXISTING_STATE")
}

type LoadedKtStateTuple = (
    Option<KtMonotonicState>,
    Option<KtMonotonicState>,
    BTreeMap<u64, [u8; 32]>,
    BTreeMap<u64, [u8; 32]>,
    u64,
);

fn load_authenticated_kt_states(
    path: &PathBuf,
    hmac_key: Option<&[u8; 32]>,
    require_existing: bool,
) -> Result<LoadedKtStateTuple, &'static str> {
    if !path.exists() {
        if require_existing {
            return Err("kt_state_file_missing_require_existing");
        }
        return Ok((None, None, BTreeMap::new(), BTreeMap::new(), 0));
    }
    let Some(key) = hmac_key else {
        return Err("missing_kt_state_hmac_key");
    };
    let bytes = fs::read(path).map_err(|_| "kt_state_read_failed")?;
    let parsed: AuthenticatedKtStateFile =
        serde_json::from_slice(&bytes).map_err(|_| "kt_state_parse_failed")?;
    if parsed.version != 1 && parsed.version != KT_STATE_FILE_VERSION {
        return Err("unsupported_kt_state_version");
    }
    let expected_mac = compute_kt_state_hmac_hex(
        key,
        parsed.version,
        parsed.state_seq,
        parsed.kt_state,
        parsed.smt_state,
        &parsed.kt_history,
        &parsed.smt_history,
    );
    let provided = parsed.hmac_sha256_hex.trim().to_ascii_lowercase();
    if provided.len() != expected_mac.len()
        || !bool::from(provided.as_bytes().ct_eq(expected_mac.as_bytes()))
    {
        return Err("kt_state_hmac_invalid");
    }
    let mut kt_hist = parsed.kt_history;
    if let Some(st) = parsed.kt_state {
        kt_hist.entry(st.last_tree_size).or_insert(st.last_root_hash);
    }
    let mut smt_hist = parsed.smt_history;
    if let Some(st) = parsed.smt_state {
        smt_hist.entry(st.last_tree_size).or_insert(st.last_root_hash);
    }
    Ok((
        parsed.kt_state,
        parsed.smt_state,
        kt_hist,
        smt_hist,
        parsed.state_seq,
    ))
}

fn is_control_only_frost_key(key_id: &str) -> bool {
    matches!(key_id, "release" | "continuity")
}

/// Keys that have strict built-in payload/policy gates and are safe to permit by
/// default on the oracle plane even when `MONARCH_FROST_ORACLE_ALLOWED_KEYS` is unset.
/// `edge_cp`, `dkim`, `dnssec`, and any unknown keys default CLOSED and require
/// explicit allowlisting via `MONARCH_FROST_ORACLE_ALLOWED_KEYS` (or admin control).
fn is_default_allowed_oracle_key(key_id: &str) -> bool {
    matches!(key_id, "kt_log" | "kt_witness" | "rln_root" | "tls_cert")
        || key_id.starts_with("tls_cert_")
}

impl MonarchFrostState {
    pub fn new(rps: f64, burst: f64) -> Self {
        let kt_state_file = std::env::var("MONARCH_FROST_KT_STATE_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let kt_state_hmac_key = parse_kt_state_hmac_key_env();
        let allow_volatile_kt_state = parse_allow_volatile_kt_state_env();
        let kt_witness_state_file = std::env::var("MONARCH_FROST_KT_WITNESS_STATE_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let kt_witness_state_hmac_key = parse_kt_witness_state_hmac_key_env();
        let allow_volatile_kt_witness_state = parse_allow_volatile_kt_witness_state_env();
        let edge_cp_state_file = std::env::var("MONARCH_FROST_EDGE_CP_STATE_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let edge_cp_state_hmac_key = parse_edge_cp_state_hmac_key_env();
        let allow_volatile_edge_cp_state = parse_allow_volatile_edge_cp_state_env();
        let require_existing_state = parse_require_existing_state_env();
        let env_allowed = parse_allowed_oracle_keys_env();
        let (allowed_oracle_keys, explicit_oracle_allowlist) = match env_allowed {
            Some(set) => (set, true),
            None => (BTreeSet::new(), false),
        };
        Self::new_with_config(
            rps,
            burst,
            kt_state_file,
            kt_state_hmac_key,
            allow_volatile_kt_state && !require_existing_state,
            kt_witness_state_file,
            kt_witness_state_hmac_key,
            allow_volatile_kt_witness_state && !require_existing_state,
            parse_kt_witness_primary_log_pubkey_env(),
            edge_cp_state_file,
            edge_cp_state_hmac_key,
            allow_volatile_edge_cp_state && !require_existing_state,
            require_existing_state,
            allowed_oracle_keys,
            explicit_oracle_allowlist,
            parse_domain_csv_env("MONARCH_FROST_DNSSEC_ALLOWED_DOMAINS"),
            parse_domain_csv_env("MONARCH_FROST_DNSSEC_LOCKED_DOMAINS"),
        )
    }

    pub fn new_with_kt_state_persistence(
        rps: f64,
        burst: f64,
        kt_state_file: PathBuf,
        hmac_key: Zeroizing<[u8; 32]>,
    ) -> Self {
        Self::new_with_config(
            rps,
            burst,
            Some(kt_state_file),
            Some(hmac_key),
            false,
            None,
            None,
            false,
            None,
            None,
            None,
            false,
            false,
            BTreeSet::new(),
            false,
            BTreeSet::new(),
            BTreeSet::new(),
        )
    }

    pub fn new_with_kt_witness_state_persistence(
        rps: f64,
        burst: f64,
        kt_witness_state_file: PathBuf,
        hmac_key: Zeroizing<[u8; 32]>,
        primary_log_pubkey: Option<[u8; 32]>,
    ) -> Self {
        Self::new_with_config(
            rps,
            burst,
            None,
            None,
            false,
            Some(kt_witness_state_file),
            Some(hmac_key),
            false,
            primary_log_pubkey,
            None,
            None,
            false,
            false,
            BTreeSet::new(),
            false,
            BTreeSet::new(),
            BTreeSet::new(),
        )
    }

    pub fn new_with_edge_cp_state_persistence(
        rps: f64,
        burst: f64,
        edge_cp_state_file: PathBuf,
        hmac_key: Zeroizing<[u8; 32]>,
    ) -> Self {
        Self::new_with_config(
            rps,
            burst,
            None,
            None,
            false,
            None,
            None,
            false,
            None,
            Some(edge_cp_state_file),
            Some(hmac_key),
            false,
            false,
            BTreeSet::new(),
            false,
            BTreeSet::new(),
            BTreeSet::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_config(
        rps: f64,
        burst: f64,
        kt_state_file: Option<PathBuf>,
        kt_state_hmac_key: Option<Zeroizing<[u8; 32]>>,
        allow_volatile_kt_state: bool,
        kt_witness_state_file: Option<PathBuf>,
        kt_witness_state_hmac_key: Option<Zeroizing<[u8; 32]>>,
        allow_volatile_kt_witness_state: bool,
        kt_witness_primary_log_pubkey: Option<[u8; 32]>,
        edge_cp_state_file: Option<PathBuf>,
        edge_cp_state_hmac_key: Option<Zeroizing<[u8; 32]>>,
        allow_volatile_edge_cp_state: bool,
        require_existing_state: bool,
        allowed_oracle_keys: BTreeSet<String>,
        explicit_oracle_allowlist: bool,
        allowed_dnssec_domains: BTreeSet<String>,
        locked_dnssec_domains: BTreeSet<String>,
    ) -> Self {
        let (kt_loaded, smt_loaded, kt_hist_loaded, smt_hist_loaded, seq_loaded, corrupted) =
            match kt_state_file.as_ref() {
                Some(path) => match load_authenticated_kt_states(
                    path,
                    kt_state_hmac_key.as_deref(),
                    require_existing_state,
                ) {
                    Ok((kt, smt, kh, sh, seq)) => (kt, smt, kh, sh, seq, false),
                    Err(reason) => {
                        if require_existing_state {
                            eprintln!(
                                "WARN: monarch frost kt_state failed closed ({reason}) under MONARCH_FROST_REQUIRE_EXISTING_STATE=1"
                            );
                        }
                        (None, None, BTreeMap::new(), BTreeMap::new(), 0, true)
                    }
                },
                None => (None, None, BTreeMap::new(), BTreeMap::new(), 0, false),
            };
        let (kt_witness_loaded, kt_witness_seq_loaded, kt_witness_corrupted) =
            match kt_witness_state_file.as_ref() {
                Some(path) => match load_authenticated_kt_witness_states(
                    path,
                    kt_witness_state_hmac_key.as_deref(),
                    require_existing_state,
                ) {
                    Ok((origins, seq)) => (origins, seq, false),
                    Err(reason) => {
                        if require_existing_state {
                            eprintln!(
                                "WARN: monarch frost kt_witness_state failed closed ({reason}) under MONARCH_FROST_REQUIRE_EXISTING_STATE=1"
                            );
                        }
                        (BTreeMap::new(), 0, true)
                    }
                },
                None => (BTreeMap::new(), 0, false),
            };
        let (edge_cp_loaded, edge_cp_seq_loaded, edge_cp_corrupted) = match edge_cp_state_file
            .as_ref()
        {
            Some(path) => match load_authenticated_edge_cp_states(
                path,
                edge_cp_state_hmac_key.as_deref(),
                require_existing_state,
            ) {
                Ok((sites, seq)) => (sites, seq, false),
                Err(reason) => {
                    if require_existing_state {
                        eprintln!(
                            "WARN: monarch frost edge_cp_state failed closed ({reason}) under MONARCH_FROST_REQUIRE_EXISTING_STATE=1"
                        );
                    }
                    (BTreeMap::new(), 0, true)
                }
            },
            None => (BTreeMap::new(), 0, false),
        };
        Self {
            keys: RwLock::new(BTreeMap::new()),
            nonces: Mutex::new(HashMap::new()),
            dkg_sessions: Mutex::new(HashMap::new()),
            dkg_identity_kp: load_or_generate_dkg_identity_keypair(),
            dkg_peer_identities: RwLock::new(parse_dkg_peer_identities_env()),
            kt_log_state: Mutex::new(KtLogGuardState {
                kt_state: kt_loaded,
                smt_state: smt_loaded,
                kt_history: kt_hist_loaded,
                smt_history: smt_hist_loaded,
            }),
            kt_witness_state: Mutex::new(kt_witness_loaded),
            kt_witness_state_seq: Mutex::new(kt_witness_seq_loaded),
            kt_witness_state_file,
            kt_witness_state_hmac_key,
            kt_witness_state_corrupted: kt_witness_corrupted,
            allow_volatile_kt_witness_state,
            kt_witness_primary_log_pubkey: RwLock::new(kt_witness_primary_log_pubkey),
            kt_state_seq: Mutex::new(seq_loaded),
            kt_state_file,
            kt_state_hmac_key,
            kt_state_corrupted: corrupted,
            allow_volatile_kt_state,
            edge_cp_state: Mutex::new(edge_cp_loaded),
            edge_cp_state_seq: Mutex::new(edge_cp_seq_loaded),
            edge_cp_state_file,
            edge_cp_state_hmac_key,
            edge_cp_state_corrupted: edge_cp_corrupted,
            allow_volatile_edge_cp_state,
            allowed_oracle_keys,
            explicit_oracle_allowlist,
            allowed_dnssec_domains,
            locked_dnssec_domains,
            rate_limiter: BlindTokenBucket::new(rps, burst),
        }
    }

    pub fn set_kt_witness_primary_log_pubkey(&self, pubkey: [u8; 32]) {
        if let Ok(mut guard) = self.kt_witness_primary_log_pubkey.write() {
            *guard = Some(pubkey);
        }
    }

    pub fn dkg_identity_pubkey_bytes(&self) -> [u8; 32] {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(self.dkg_identity_kp.public_key().as_ref());
        arr
    }

    pub fn dkg_identity_pubkey_hex(&self) -> String {
        HEXLOWER.encode(&self.dkg_identity_pubkey_bytes())
    }

    pub fn register_dkg_peer_identity(&self, node_id: u16, pubkey: [u8; 32]) {
        if node_id == 0 {
            return;
        }
        let mut peers = self
            .dkg_peer_identities
            .write()
            .unwrap_or_else(|e| e.into_inner());
        peers.insert(node_id, pubkey);
    }

    #[cfg(test)]
    pub(crate) fn set_allowed_oracle_keys(&mut self, keys: &[&str]) {
        self.allowed_oracle_keys = keys
            .iter()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        self.explicit_oracle_allowlist = true;
    }

    #[cfg(test)]
    pub(crate) fn set_allowed_dnssec_domains(&mut self, domains: &[&str]) {
        self.allowed_dnssec_domains = domains
            .iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
    }

    #[cfg(test)]
    pub(crate) fn set_locked_dnssec_domains(&mut self, domains: &[&str]) {
        self.locked_dnssec_domains = domains
            .iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
    }

    fn domain_matches_set(set: &BTreeSet<String>, domain: &str) -> bool {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }
        set.iter().any(|entry| {
            normalized == *entry
                || (normalized.len() > entry.len()
                    && normalized.ends_with(entry.as_str())
                    && normalized.as_bytes()[normalized.len() - entry.len() - 1] == b'.')
        })
    }

    fn is_locked_dnssec_domain(&self, domain: &str) -> bool {
        Self::domain_matches_set(&self.locked_dnssec_domains, domain)
    }

    fn is_allowed_dnssec_domain(&self, domain: &str) -> bool {
        Self::domain_matches_set(&self.allowed_dnssec_domains, domain)
    }

    fn ensure_kt_persistence_ready(&self) -> Result<(), (u16, JsonValue)> {
        if self.kt_state_corrupted {
            return Err((
                500,
                json!({
                    "error": "kt_log anti-rollback state file failed integrity/HMAC verification (fail-closed)",
                }),
            ));
        }
        if self.kt_state_file.is_none() && !self.allow_volatile_kt_state {
            return Err((
                503,
                json!({
                    "error": "kt_log anti-rollback persistence (MONARCH_FROST_KT_STATE_FILE) is not configured",
                }),
            ));
        }
        if self.kt_state_file.is_some() && self.kt_state_hmac_key.is_none() {
            return Err((
                503,
                json!({
                    "error": "kt_log anti-rollback HMAC key (MONARCH_FROST_KT_STATE_HMAC_KEY) is not configured",
                }),
            ));
        }
        Ok(())
    }

    fn persist_kt_states(
        &self,
        kt: Option<KtMonotonicState>,
        smt: Option<KtMonotonicState>,
        kt_history: &BTreeMap<u64, [u8; 32]>,
        smt_history: &BTreeMap<u64, [u8; 32]>,
    ) -> Result<(), &'static str> {
        let Some(ref path) = self.kt_state_file else {
            return if self.allow_volatile_kt_state {
                Ok(())
            } else {
                Err("kt_log anti-rollback state file is not configured")
            };
        };
        let Some(ref hmac_key) = self.kt_state_hmac_key else {
            return Err("kt_log anti-rollback HMAC key is not configured");
        };
        let mut seq_guard = self.kt_state_seq.lock().unwrap_or_else(|e| e.into_inner());
        let next_seq = seq_guard.saturating_add(1);
        let mac_hex = compute_kt_state_hmac_hex(
            hmac_key,
            KT_STATE_FILE_VERSION,
            next_seq,
            kt,
            smt,
            kt_history,
            smt_history,
        );
        let payload = AuthenticatedKtStateFile {
            version: KT_STATE_FILE_VERSION,
            state_seq: next_seq,
            kt_state: kt,
            smt_state: smt,
            kt_history: kt_history.clone(),
            smt_history: smt_history.clone(),
            hmac_sha256_hex: mac_hex,
        };
        let bytes = serde_json::to_vec(&payload).map_err(|_| "failed to serialize kt_log state")?;
        let tmp = path.with_extension("tmp");
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&tmp)
            .map_err(|_| "failed to open kt_log anti-rollback temp file")?;
        f.write_all(&bytes)
            .map_err(|_| "failed to write kt_log anti-rollback temp file")?;
        f.sync_all()
            .map_err(|_| "failed to sync kt_log anti-rollback temp file")?;
        drop(f);
        fs::rename(&tmp, path).map_err(|_| "failed to atomically replace kt_log state file")?;
        *seq_guard = next_seq;
        Ok(())
    }

    fn ensure_kt_witness_persistence_ready(&self) -> Result<(), (u16, JsonValue)> {
        if self.kt_witness_state_corrupted {
            return Err((
                500,
                json!({
                    "error": "kt_witness anti-rollback state file failed integrity/HMAC verification (fail-closed)",
                }),
            ));
        }
        if self.kt_witness_state_file.is_none() && !self.allow_volatile_kt_witness_state {
            return Err((
                503,
                json!({
                    "error": "kt_witness anti-rollback persistence (MONARCH_FROST_KT_WITNESS_STATE_FILE) is not configured",
                }),
            ));
        }
        if self.kt_witness_state_file.is_some() && self.kt_witness_state_hmac_key.is_none() {
            return Err((
                503,
                json!({
                    "error": "kt_witness anti-rollback HMAC key (MONARCH_FROST_KT_WITNESS_STATE_HMAC_KEY) is not configured",
                }),
            ));
        }
        Ok(())
    }

    fn persist_kt_witness_states(
        &self,
        origins: &BTreeMap<String, KtMonotonicState>,
    ) -> Result<(), &'static str> {
        let Some(ref path) = self.kt_witness_state_file else {
            return if self.allow_volatile_kt_witness_state {
                Ok(())
            } else {
                Err("kt_witness anti-rollback state file is not configured")
            };
        };
        let Some(ref hmac_key) = self.kt_witness_state_hmac_key else {
            return Err("kt_witness anti-rollback HMAC key is not configured");
        };
        let mut seq_guard = self
            .kt_witness_state_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let next_seq = seq_guard.saturating_add(1);
        let mac_hex = compute_kt_witness_state_hmac_hex(
            hmac_key,
            KT_WITNESS_STATE_FILE_VERSION,
            next_seq,
            origins,
        );
        let payload = AuthenticatedKtWitnessStateFile {
            version: KT_WITNESS_STATE_FILE_VERSION,
            state_seq: next_seq,
            origins: origins.clone(),
            hmac_sha256_hex: mac_hex,
        };
        let bytes =
            serde_json::to_vec(&payload).map_err(|_| "failed to serialize kt_witness state")?;
        let tmp = path.with_extension("tmp");
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&tmp)
            .map_err(|_| "failed to open kt_witness anti-rollback temp file")?;
        f.write_all(&bytes)
            .map_err(|_| "failed to write kt_witness anti-rollback temp file")?;
        f.sync_all()
            .map_err(|_| "failed to sync kt_witness anti-rollback temp file")?;
        drop(f);
        fs::rename(&tmp, path).map_err(|_| "failed to atomically replace kt_witness state file")?;
        *seq_guard = next_seq;
        Ok(())
    }

    fn resolve_kt_witness_primary_log_pubkey(&self) -> Option<[u8; 32]> {
        if let Ok(guard) = self.kt_witness_primary_log_pubkey.read()
            && let Some(pk) = *guard
        {
            return Some(pk);
        }
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get("kt_log")
            .map(|ks| ks.group_public_key_bytes())
    }

    fn ensure_edge_cp_persistence_ready(&self) -> Result<(), (u16, JsonValue)> {
        if self.edge_cp_state_corrupted {
            return Err((
                500,
                json!({
                    "error": "edge_cp anti-rollback state file failed integrity/HMAC verification (fail-closed)",
                }),
            ));
        }
        if self.edge_cp_state_file.is_none() && !self.allow_volatile_edge_cp_state {
            return Err((
                503,
                json!({
                    "error": "edge_cp anti-rollback persistence (MONARCH_FROST_EDGE_CP_STATE_FILE) is not configured",
                }),
            ));
        }
        if self.edge_cp_state_file.is_some() && self.edge_cp_state_hmac_key.is_none() {
            return Err((
                503,
                json!({
                    "error": "edge_cp anti-rollback HMAC key (MONARCH_FROST_EDGE_CP_STATE_HMAC_KEY) is not configured",
                }),
            ));
        }
        Ok(())
    }

    fn persist_edge_cp_states(
        &self,
        sites: &BTreeMap<u64, EdgeCpMonotonicState>,
    ) -> Result<(), &'static str> {
        let Some(ref path) = self.edge_cp_state_file else {
            return if self.allow_volatile_edge_cp_state {
                Ok(())
            } else {
                Err("edge_cp anti-rollback state file is not configured")
            };
        };
        let Some(ref hmac_key) = self.edge_cp_state_hmac_key else {
            return Err("edge_cp anti-rollback HMAC key is not configured");
        };
        let mut seq_guard = self
            .edge_cp_state_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let next_seq = seq_guard.saturating_add(1);
        let mac_hex =
            compute_edge_cp_state_hmac_hex(hmac_key, EDGE_CP_STATE_FILE_VERSION, next_seq, sites);
        let payload = AuthenticatedEdgeCpStateFile {
            version: EDGE_CP_STATE_FILE_VERSION,
            state_seq: next_seq,
            sites: sites.clone(),
            hmac_sha256_hex: mac_hex,
        };
        let bytes =
            serde_json::to_vec(&payload).map_err(|_| "failed to serialize edge_cp state")?;
        let tmp = path.with_extension("tmp");
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&tmp)
            .map_err(|_| "failed to open edge_cp anti-rollback temp file")?;
        f.write_all(&bytes)
            .map_err(|_| "failed to write edge_cp anti-rollback temp file")?;
        f.sync_all()
            .map_err(|_| "failed to sync edge_cp anti-rollback temp file")?;
        drop(f);
        fs::rename(&tmp, path).map_err(|_| "failed to atomically replace edge_cp state file")?;
        *seq_guard = next_seq;
        Ok(())
    }

    fn authorize_key_signing(
        &self,
        key_id: &str,
        peer_is_control: bool,
    ) -> Result<(), (u16, JsonValue)> {
        if is_control_only_frost_key(key_id) && !peer_is_control {
            return Err((
                403,
                json!({
                    "error": "FROST key_id requires admin control peer",
                    "key_id": key_id,
                }),
            ));
        }
        if !peer_is_control {
            if self.explicit_oracle_allowlist {
                if !self.allowed_oracle_keys.contains(key_id) {
                    return Err((
                        403,
                        json!({
                            "error": "FROST key_id not permitted by MONARCH_FROST_ORACLE_ALLOWED_KEYS",
                            "key_id": key_id,
                        }),
                    ));
                }
            } else if !is_default_allowed_oracle_key(key_id) {
                return Err((
                    403,
                    json!({
                        "error": "FROST key_id defaults closed on oracle plane; explicitly allowlist via MONARCH_FROST_ORACLE_ALLOWED_KEYS or use admin control peer",
                        "key_id": key_id,
                    }),
                ));
            }
        }
        Ok(())
    }

    /// Loads an `mf1:...` token directly into RAM (used by tests & optional RAM-file boot).
    pub fn unseal_token(
        &self,
        token: &str,
        require_same_group_pubkey: bool,
    ) -> Result<JsonValue, String> {
        let parsed = parse_frost_share_token(token)?;
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());

        if let Some(existing) = keys.get(&parsed.key_id) {
            if require_same_group_pubkey
                && existing.group_public_key_bytes() != parsed.key_share.group_public_key_bytes()
            {
                return Err(
                    "refresh rejected: group_pubkey_hex does not match active FROST key"
                        .to_string(),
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
            .kt_log_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .kt_state
            .map(|s| s.last_tree_size);
        if let Some(map) = status_obj.as_object_mut() {
            map.insert("frost_keys_loaded".to_string(), json!(key_ids.len()));
            map.insert("frost_key_ids".to_string(), json!(key_ids));
            map.insert(
                "frost_dkg_identity_pubkey_hex".to_string(),
                json!(self.dkg_identity_pubkey_hex()),
            );
            map.insert(
                "kt_log_persistence_configured".to_string(),
                json!(self.kt_state_file.is_some() && self.kt_state_hmac_key.is_some()),
            );
            map.insert(
                "kt_log_state_corrupted".to_string(),
                json!(self.kt_state_corrupted),
            );
            if let Some(sz) = kt_hwm {
                map.insert("kt_log_high_water_tree_size".to_string(), json!(sz));
            }
            let edge_cp_sites = self
                .edge_cp_state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len();
            map.insert(
                "edge_cp_persistence_configured".to_string(),
                json!(self.edge_cp_state_file.is_some() && self.edge_cp_state_hmac_key.is_some()),
            );
            map.insert(
                "edge_cp_state_corrupted".to_string(),
                json!(self.edge_cp_state_corrupted),
            );
            map.insert("edge_cp_tracked_sites".to_string(), json!(edge_cp_sites));
            let kt_witness_origins = self
                .kt_witness_state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len();
            map.insert(
                "kt_witness_persistence_configured".to_string(),
                json!(
                    self.kt_witness_state_file.is_some()
                        && self.kt_witness_state_hmac_key.is_some()
                ),
            );
            map.insert(
                "kt_witness_state_corrupted".to_string(),
                json!(self.kt_witness_state_corrupted),
            );
            map.insert(
                "kt_witness_tracked_origins".to_string(),
                json!(kt_witness_origins),
            );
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
            return (
                403,
                json!({ "error": "control endpoint requires admin peer" }),
            );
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
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for frost unseal" }),
                );
            }
        };

        let result = self.unseal_token(&req.token, req.refresh);
        zeroize_with_fence(&mut req.token);
        match result {
            Ok(resp) => (200, resp),
            Err(msg) => (400, json!({ "error": msg })),
        }
    }

    /// Immediately wipes all loaded FROST key shares and ephemeral nonces from RAM
    /// (used by dead-man's switch and emergency auto-seal). Preserves anti-rollback state.
    pub fn seal_all(&self) {
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let mut nonces = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
        keys.clear();
        nonces.clear();
    }

    pub fn handle_seal(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (
                403,
                json!({ "error": "control endpoint requires admin peer" }),
            );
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

        match req
            .key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(kid) => {
                let removed = keys.remove(kid).is_some();
                nonces.retain(|_, entry| entry.key_id != kid);
                // Intentionally preserve kt_state and smt_state across seal/unseal so
                // sealing a key can never reset monotonic anti-rollback high-water marks.
                (
                    200,
                    json!({ "ok": true, "sealed": kid, "removed": removed }),
                )
            }
            None => {
                let count = keys.len();
                keys.clear();
                nonces.clear();
                let mut dkg = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
                dkg.clear();
                (
                    200,
                    json!({ "ok": true, "sealed_all": true, "removed_count": count }),
                )
            }
        }
    }

    /// Zero-Dealer Pedersen DKG / Live Proactive Refresh Round 1 (admin-only).
    /// Generates this node's polynomial strictly inside SEV-SNP RAM and signs its
    /// ephemeral X25519 transport public key + Round-1 commitments under its
    /// Ed25519 identity key so a compromised coordinator cannot MITM Round-2 shares.
    pub fn handle_dkg_round1(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (
                403,
                json!({ "error": "control endpoint requires admin peer" }),
            );
        }
        #[derive(Deserialize)]
        struct DkgR1Req {
            key_id: String,
            node_id: u16,
            threshold: u16,
            max_signers: u16,
            #[serde(default)]
            refresh: bool,
            #[serde(default)]
            ceremony_id: Option<String>,
        }
        let parsed: Result<DkgR1Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for frost dkg round1" }),
                );
            }
        };
        let key_id = req.key_id.trim();
        if !valid_frost_key_id(key_id) {
            return (400, json!({ "error": "invalid FROST key_id" }));
        }
        let ceremony_id = req
            .ceremony_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();
        if ceremony_id.len() > 128
            || !ceremony_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return (400, json!({ "error": "invalid DKG ceremony_id" }));
        }

        if req.refresh {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            let Some(existing) = keys.get(key_id) else {
                return (
                    404,
                    json!({ "error": "cannot refresh: FROST key_id not currently unsealed" }),
                );
            };
            if existing.node_id != req.node_id
                || existing.threshold != req.threshold
                || existing.max_signers != req.max_signers
            {
                return (
                    400,
                    json!({ "error": "refresh parameters do not match active FROST key" }),
                );
            }
        }

        // Ensure own identity key is registered (and never conflicts with a pinned peer identity).
        let own_id_pk = self.dkg_identity_pubkey_bytes();
        {
            let mut peers = self
                .dkg_peer_identities
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = peers.get(&req.node_id) {
                if *existing != own_id_pk {
                    return (
                        403,
                        json!({
                            "error": "local DKG node_id conflicts with pinned peer identity key",
                        }),
                    );
                }
            } else {
                peers.insert(req.node_id, own_id_pk);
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
        let commitments_digest_hex =
            compute_dkg_round1_commitments_digest_hex(&pkg.commitments, &pkg.pok_r, &pkg.pok_mu);
        let attest_payload = canonical_dkg_transport_attestation_payload(
            key_id,
            &ceremony_id,
            pkg.node_id,
            req.threshold,
            req.max_signers,
            req.refresh,
            &transport_pubkey_hex,
            &commitments_digest_hex,
        );
        let transport_sig = self.dkg_identity_kp.sign(attest_payload.as_bytes());
        let transport_pubkey_sig_hex = HEXLOWER.encode(transport_sig.as_ref());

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
                    ceremony_id: ceremony_id.clone(),
                    created_at: now,
                    round2_emitted: false,
                    transport_kp,
                    own_commitments_digest_hex: commitments_digest_hex.clone(),
                    own_transport_sig_hex: transport_pubkey_sig_hex.clone(),
                    verified_peer_transport_pks: BTreeMap::new(),
                    secret,
                },
            );
        }

        let commitments_hex: Vec<String> =
            pkg.commitments.iter().map(|c| HEXLOWER.encode(c)).collect();

        (
            200,
            json!({
                "ok": true,
                "session_id": HEXLOWER.encode(&session_id),
                "ceremony_id": ceremony_id,
                "key_id": key_id,
                "node_id": pkg.node_id,
                "refresh": req.refresh,
                "identity_pubkey_hex": HEXLOWER.encode(&own_id_pk),
                "commitments_digest_hex": commitments_digest_hex,
                "transport_pubkey_hex": transport_pubkey_hex,
                "transport_pubkey_sig_hex": transport_pubkey_sig_hex,
                "round1_package": {
                    "node_id": pkg.node_id,
                    "commitments_hex": commitments_hex,
                    "pok_r_hex": HEXLOWER.encode(&pkg.pok_r),
                    "pok_mu_hex": HEXLOWER.encode(&pkg.pok_mu),
                }
            }),
        )
    }

    /// Zero-Dealer Pedersen DKG / Live Refresh Round 2 (admin-only): verifies every
    /// recipient's signed X25519 transport pubkey against its registered Ed25519
    /// peer identity key BEFORE encrypting share `f_i(j)`, so a compromised
    /// coordinator cannot substitute its own X25519 key to intercept shares.
    pub fn handle_dkg_round2(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (
                403,
                json!({ "error": "control endpoint requires admin peer" }),
            );
        }
        #[derive(Deserialize)]
        struct PeerTransportKeyWire {
            node_id: u16,
            transport_pubkey_hex: String,
            transport_pubkey_sig_hex: String,
            commitments_digest_hex: String,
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
                    json!({ "error": "invalid JSON body for frost dkg round2 (requires signed peer_transport_pubkeys)" }),
                );
            }
        };
        let Ok(sid) = decode_16_hex(&req.session_id) else {
            return (400, json!({ "error": "invalid session_id" }));
        };

        let mut peer_entries: BTreeMap<u16, ([u8; FROST_DKG_TRANSPORT_PK_LEN], [u8; 64], String)> =
            BTreeMap::new();
        for p in &req.peer_transport_pubkeys {
            let Ok(pk) = decode_32_hex(&p.transport_pubkey_hex) else {
                return (400, json!({ "error": "invalid peer transport_pubkey_hex" }));
            };
            let Ok(sig) = decode_fixed_hex::<64>(&p.transport_pubkey_sig_hex) else {
                return (
                    400,
                    json!({ "error": "invalid peer transport_pubkey_sig_hex" }),
                );
            };
            let Ok(digest_bytes) = decode_32_hex(&p.commitments_digest_hex) else {
                return (
                    400,
                    json!({ "error": "invalid peer commitments_digest_hex" }),
                );
            };
            let digest_hex = HEXLOWER.encode(&digest_bytes);
            if peer_entries
                .insert(p.node_id, (pk, sig, digest_hex))
                .is_some()
            {
                return (
                    400,
                    json!({ "error": "duplicate node_id in peer_transport_pubkeys" }),
                );
            }
        }

        let peer_identities_snapshot = self
            .dkg_peer_identities
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let mut sessions = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        sessions.retain(|_, s| now.duration_since(s.created_at) <= FROST_DKG_TTL);
        let Some(sess) = sessions.get_mut(&sid) else {
            return (410, json!({ "error": "DKG session unknown or expired" }));
        };
        if peer_entries.len() != sess.secret.max_signers as usize {
            return (
                400,
                json!({ "error": "peer_transport_pubkeys must contain all max_signers participants" }),
            );
        }
        let own_pk = sess.transport_kp.public_key_bytes();
        let Some((own_wire_pk, _, own_wire_digest)) = peer_entries.get(&sess.secret.node_id) else {
            return (
                400,
                json!({ "error": "local node missing from peer_transport_pubkeys" }),
            );
        };
        if own_wire_pk != &own_pk || own_wire_digest != &sess.own_commitments_digest_hex {
            return (
                400,
                json!({ "error": "local node transport_pubkey_hex or commitments_digest mismatch" }),
            );
        }

        // Authenticate EVERY participant's X25519 transport public key under its
        // registered Ed25519 identity key BEFORE encrypting any share!
        let mut verified_map: BTreeMap<u16, ([u8; FROST_DKG_TRANSPORT_PK_LEN], String)> =
            BTreeMap::new();
        for (&peer_id, (pk, sig, digest_hex)) in &peer_entries {
            let Some(peer_id_pk) = peer_identities_snapshot.get(&peer_id) else {
                return (
                    403,
                    json!({
                        "error": "DKG peer has no registered Ed25519 identity key (fail-closed)",
                        "peer_node_id": peer_id,
                    }),
                );
            };
            let pk_hex = HEXLOWER.encode(pk);
            let canonical = canonical_dkg_transport_attestation_payload(
                &sess.key_id,
                &sess.ceremony_id,
                peer_id,
                sess.secret.threshold,
                sess.secret.max_signers,
                sess.secret.is_refresh,
                &pk_hex,
                digest_hex,
            );
            if verify_ed25519_strict_bytes(peer_id_pk, canonical.as_bytes(), sig).is_err() {
                return (
                    403,
                    json!({
                        "error": "DKG peer transport_pubkey signature verification failed (possible coordinator MITM)",
                        "peer_node_id": peer_id,
                    }),
                );
            }
            verified_map.insert(peer_id, (*pk, digest_hex.clone()));
        }

        if sess.round2_emitted {
            return (
                409,
                json!({ "error": "DKG round2 shares already emitted for this session" }),
            );
        }
        sess.round2_emitted = true;
        sess.verified_peer_transport_pks = verified_map;

        let shares = match frost_dkg_round2_shares(&sess.secret) {
            Ok(s) => s,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let sender_pk_hex = HEXLOWER.encode(&own_pk);
        let mut shares_json: Vec<JsonValue> = Vec::with_capacity(shares.len());
        for s in &shares {
            let Some((recipient_pk, _)) = sess.verified_peer_transport_pks.get(&s.recipient_id)
            else {
                return (
                    400,
                    json!({ "error": "missing verified recipient transport_pubkey_hex" }),
                );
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
                "sender_transport_pubkey_sig_hex": sess.own_transport_sig_hex,
                "sender_commitments_digest_hex": sess.own_commitments_digest_hex,
                "nonce_hex": HEXLOWER.encode(&nonce),
                "encrypted_share_hex": HEXLOWER.encode(&ct),
            }));
        }

        (
            200,
            json!({
                "ok": true,
                "session_id": HEXLOWER.encode(&sid),
                "ceremony_id": sess.ceremony_id,
                "key_id": sess.key_id,
                "node_id": sess.secret.node_id,
                "shares": shares_json,
            }),
        )
    }

    /// Zero-Dealer Pedersen DKG / Live Refresh Finalize (admin-only): verifies every
    /// sender's Ed25519-authenticated `sender_transport_pubkey_hex` bound to its
    /// Round-1 commitments BEFORE decrypting shares, then verifies all peers' Schnorr
    /// PoKs + Feldman VSS shares, installs the resulting `FrostKeyShare` directly
    /// into locked RAM, and destroys the ephemeral DKG polynomial.
    pub fn handle_dkg_finalize(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (
                403,
                json!({ "error": "control endpoint requires admin peer" }),
            );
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
            sender_transport_pubkey_sig_hex: String,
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
                    json!({ "error": "invalid JSON body for frost dkg finalize (requires authenticated encrypted shares)" }),
                );
            }
        };
        let Ok(sid) = decode_16_hex(&req.session_id) else {
            return (400, json!({ "error": "invalid session_id" }));
        };

        let mut r1_packages = Vec::with_capacity(req.round1_packages.len());
        let mut r1_digests_by_node: BTreeMap<u16, String> = BTreeMap::new();
        for p in &req.round1_packages {
            let mut commitments = Vec::with_capacity(p.commitments_hex.len());
            for c_hex in &p.commitments_hex {
                let Ok(c) = decode_32_hex(c_hex) else {
                    return (
                        400,
                        json!({ "error": "invalid commitment hex in DKG round1_packages" }),
                    );
                };
                commitments.push(c);
            }
            let Ok(pok_r) = decode_32_hex(&p.pok_r_hex) else {
                return (400, json!({ "error": "invalid pok_r_hex" }));
            };
            let Ok(pok_mu) = decode_32_hex(&p.pok_mu_hex) else {
                return (400, json!({ "error": "invalid pok_mu_hex" }));
            };
            let digest_hex =
                compute_dkg_round1_commitments_digest_hex(&commitments, &pok_r, &pok_mu);
            if r1_digests_by_node.insert(p.node_id, digest_hex).is_some() {
                return (
                    400,
                    json!({ "error": "duplicate node_id in DKG round1_packages" }),
                );
            }
            r1_packages.push(FrostDkgRound1Package {
                node_id: p.node_id,
                commitments,
                pok_r,
                pok_mu,
            });
        }

        let peer_identities_snapshot = self
            .dkg_peer_identities
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let popped = {
            let mut sessions = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            sessions.retain(|_, s| now.duration_since(s.created_at) <= FROST_DKG_TTL);
            sessions.remove(&sid)
        };
        let Some(sess) = popped else {
            return (
                410,
                json!({ "error": "DKG session unknown, expired, or already finalized" }),
            );
        };

        let mut received_shares = Vec::with_capacity(req.received_shares.len());
        for s in &req.received_shares {
            let Ok(sender_pk) = decode_32_hex(&s.sender_transport_pubkey_hex) else {
                return (
                    400,
                    json!({ "error": "invalid sender_transport_pubkey_hex" }),
                );
            };
            let Ok(sender_sig) = decode_fixed_hex::<64>(&s.sender_transport_pubkey_sig_hex) else {
                return (
                    400,
                    json!({ "error": "invalid sender_transport_pubkey_sig_hex" }),
                );
            };
            let Some(sender_id_pk) = peer_identities_snapshot.get(&s.sender_id) else {
                return (
                    403,
                    json!({
                        "error": "DKG share sender has no registered Ed25519 identity key (fail-closed)",
                        "sender_id": s.sender_id,
                    }),
                );
            };
            let Some(r1_digest_hex) = r1_digests_by_node.get(&s.sender_id) else {
                return (
                    400,
                    json!({
                        "error": "DKG share sender missing from round1_packages",
                        "sender_id": s.sender_id,
                    }),
                );
            };
            let sender_pk_hex = HEXLOWER.encode(&sender_pk);
            let canonical = canonical_dkg_transport_attestation_payload(
                &sess.key_id,
                &sess.ceremony_id,
                s.sender_id,
                sess.secret.threshold,
                sess.secret.max_signers,
                sess.secret.is_refresh,
                &sender_pk_hex,
                r1_digest_hex,
            );
            // Authenticate sender_transport_pubkey_hex BEFORE decrypting the X25519 share!
            if verify_ed25519_strict_bytes(sender_id_pk, canonical.as_bytes(), &sender_sig).is_err()
            {
                return (
                    403,
                    json!({
                        "error": "DKG sender_transport_pubkey signature invalid (possible coordinator MITM)",
                        "sender_id": s.sender_id,
                    }),
                );
            }
            if let Some((r2_pk, r2_digest)) = sess.verified_peer_transport_pks.get(&s.sender_id)
                && (r2_pk != &sender_pk || r2_digest != r1_digest_hex)
            {
                return (
                    403,
                    json!({
                        "error": "DKG sender_transport_pubkey or round1 commitments diverged from Round 2",
                        "sender_id": s.sender_id,
                    }),
                );
            }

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
                return (
                    404,
                    json!({ "error": "active FROST key vanished during refresh" }),
                );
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
                return (
                    400,
                    json!({ "error": "maximum number of loaded FROST keys reached" }),
                );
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
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for frost commit" }),
                );
            }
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
            return (
                404,
                json!({ "error": "FROST key_id not unsealed on this node" }),
            );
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
            #[serde(default, alias = "config_bundle_b64")]
            edge_bundle_b64: Option<String>,
            #[serde(default)]
            primary_checkpoint_sig_b64: Option<String>,
            #[serde(default)]
            consistency_proof_b64: Option<Vec<String>>,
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
            _ => {
                return (
                    400,
                    json!({ "error": "invalid nonce_id (expected 32 hex chars)" }),
                );
            }
        };
        let mut nonce_id = [0u8; 16];
        nonce_id.copy_from_slice(&nonce_id_vec);

        let message = match BASE64.decode(req.message_b64.trim().as_bytes()) {
            Ok(m) if m.len() <= MAX_FROST_MESSAGE_BYTES => m,
            Ok(_) => {
                return (
                    413,
                    json!({ "error": "message exceeds 64 KiB FROST limit" }),
                );
            }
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
            return (
                404,
                json!({ "error": "FROST key_id not unsealed on this node" }),
            );
        };

        // Atomically pop nonce_id from RAM before signing so it can NEVER be reused.
        let popped = {
            let mut store = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            store.retain(|_, entry| now.duration_since(entry.created_at) <= FROST_NONCE_TTL);
            store.remove(&nonce_id)
        };
        let Some(entry) = popped else {
            return (
                410,
                json!({ "error": "ephemeral FROST nonce unknown, expired, or already spent" }),
            );
        };
        if entry.key_id != req.key_id.trim() {
            return (
                400,
                json!({ "error": "nonce_id does not belong to requested key_id" }),
            );
        }

        // Enforce per-key_id payload format policy on runtime signing.
        if key_id == "rln_root" && !message.starts_with(b"elektrine-rln-root-v1\n") {
            return (
                400,
                json!({ "error": "rln_root signing policy requires elektrine-rln-root-v1 payload" }),
            );
        }

        // Edge control-plane (`edge_cp` / `edge_cp_*`): enforce strict payload format,
        // platform-only origin security invariants, and monotonic per-site bundle
        // revision/timestamp anti-rollback (persisted in HMAC-authenticated state file
        // when configured).
        if key_id == "edge_cp" || key_id.starts_with("edge_cp_") {
            let Some(kind) = classify_edge_cp_message(&message) else {
                return (
                    400,
                    json!({
                        "error": "edge_cp signing policy requires config-bundle-body-v1, signed bundle metadata, dns-mirror-body-v1, elektrine-node-bootstrap-sig-v1, or elektrine-edge-* payload"
                    }),
                );
            };
            match kind {
                EdgeCpPayloadKind::ConfigBundleBody {
                    body_sha256_hex,
                    etag,
                    exp,
                    site_id,
                } => {
                    if let Err(err_resp) = self.ensure_edge_cp_persistence_ready() {
                        return err_resp;
                    }
                    let Some(bundle_b64) = req
                        .edge_bundle_b64
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return (
                            400,
                            json!({
                                "error": "edge_cp signing policy requires edge_bundle_b64 for config-bundle-body-v1 payload"
                            }),
                        );
                    };
                    let (verified_site_id, next_state) = match validate_edge_bundle_json(
                        bundle_b64,
                        Some(body_sha256_hex),
                        Some(etag),
                        Some(exp),
                        Some(site_id),
                    ) {
                        Ok(pair) => pair,
                        Err(err_resp) => return err_resp,
                    };
                    return self.sign_edge_cp_bundle_atomic(
                        key_id,
                        &key_share,
                        entry.nonces,
                        &commitments,
                        &message,
                        verified_site_id,
                        next_state,
                    );
                }
                EdgeCpPayloadKind::ConfigBundleMeta { etag, exp, site_id } => {
                    if let Err(err_resp) = self.ensure_edge_cp_persistence_ready() {
                        return err_resp;
                    }
                    let Some(bundle_b64) = req
                        .edge_bundle_b64
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return (
                            400,
                            json!({
                                "error": "edge_cp signing policy requires edge_bundle_b64 for ConfigBundle metadata payload"
                            }),
                        );
                    };
                    let (verified_site_id, next_state) = match validate_edge_bundle_json(
                        bundle_b64,
                        None,
                        Some(etag),
                        Some(exp),
                        Some(site_id),
                    ) {
                        Ok(pair) => pair,
                        Err(err_resp) => return err_resp,
                    };
                    return self.sign_edge_cp_bundle_atomic(
                        key_id,
                        &key_share,
                        entry.nonces,
                        &commitments,
                        &message,
                        verified_site_id,
                        next_state,
                    );
                }
                EdgeCpPayloadKind::AllowedNonBundle => {
                    if let Some(bundle_b64) = req
                        .edge_bundle_b64
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if let Err(err_resp) = self.ensure_edge_cp_persistence_ready() {
                            return err_resp;
                        }
                        let (verified_site_id, next_state) =
                            match validate_edge_bundle_json(bundle_b64, None, None, None, None) {
                                Ok(pair) => pair,
                                Err(err_resp) => return err_resp,
                            };
                        return self.sign_edge_cp_bundle_atomic(
                            key_id,
                            &key_share,
                            entry.nonces,
                            &commitments,
                            &message,
                            verified_site_id,
                            next_state,
                        );
                    }
                }
            }
        }

        // DKIM (`dkim` / `dkim_*`): RFC 8463 Ed25519-SHA256 signs a 32-byte SHA-256 digest.
        if (key_id == "dkim" || key_id.starts_with("dkim_")) && message.len() != 32 {
            return (
                400,
                json!({ "error": "dkim signing policy requires exact 32-byte SHA-256 signing digest" }),
            );
        }

        // Threshold-TLS (`tls_cert` / `tls_cert_*`): only sign valid RFC 8446 server
        // CertificateVerify preimages.
        if (key_id == "tls_cert" || key_id.starts_with("tls_cert_"))
            && !is_valid_tls13_server_cert_verify_preimage(&message)
        {
            return (
                400,
                json!({ "error": "tls_cert signing policy requires valid RFC 8446 server CertificateVerify preimage" }),
            );
        }

        // DNSSEC core-record policy gate (`dnssec` / `dnssec_*`): enforce valid RFC 4034
        // RRSIG signing preimage (header + full canonical wire RRset). Non-control callers
        // default CLOSED and require explicit zone approval in MONARCH_FROST_DNSSEC_ALLOWED_DOMAINS
        // while also blocking critical RRsets on locked domains.
        if key_id == "dnssec" || key_id.starts_with("dnssec_") {
            let Some(parsed_rrsig) = parse_rfc4034_rrsig_preimage(&message) else {
                return (
                    400,
                    json!({ "error": "dnssec signing policy requires valid RFC 4034 RRSIG preimage and canonical RRset" }),
                );
            };
            if !peer_is_control {
                if !self.is_allowed_dnssec_domain(&parsed_rrsig.signer_name)
                    || !self.is_allowed_dnssec_domain(&parsed_rrsig.owner_name)
                {
                    return (
                        403,
                        json!({
                            "error": "dnssec policy gate defaults closed: zone not explicitly permitted by MONARCH_FROST_DNSSEC_ALLOWED_DOMAINS",
                            "signer_name": parsed_rrsig.signer_name,
                            "owner_name": parsed_rrsig.owner_name,
                        }),
                    );
                }
                // Protect A(1), NS(2), CNAME(5), SOA(6), MX(15), TXT(16), AAAA(28),
                // DS(43), DNSKEY(48), TLSA(52), SVCB(64), HTTPS(65), and CAA(257) on locked domains.
                let is_protected_rrset = matches!(
                    parsed_rrsig.type_covered,
                    1 | 2 | 5 | 6 | 15 | 16 | 28 | 43 | 48 | 52 | 64 | 65 | 257
                );
                if is_protected_rrset
                    && (self.is_locked_dnssec_domain(&parsed_rrsig.signer_name)
                        || self.is_locked_dnssec_domain(&parsed_rrsig.owner_name))
                {
                    return (
                        403,
                        json!({
                            "error": "dnssec policy gate blocked non-control signing of locked RRset",
                            "signer_name": parsed_rrsig.signer_name,
                            "owner_name": parsed_rrsig.owner_name,
                            "rr_type": parsed_rrsig.type_covered,
                        }),
                    );
                }
            }
        }

        // Enforce kt_witness C2SP cosignature/v1 format, HMAC-authenticated persistent
        // anti-rollback/anti-equivocation state, primary log checkpoint signature
        // verification, and RFC 6962 Merkle consistency proof verification before signing.
        if key_id == "kt_witness" {
            if let Err(err_resp) = self.ensure_kt_witness_persistence_ready() {
                return err_resp;
            }
            let Some((origin, _timestamp_sec, tree_size, root_hash, checkpoint_body)) =
                extract_c2sp_cosignature_v1_full(&message)
            else {
                return (
                    400,
                    json!({
                        "error": "kt_witness signing policy requires valid C2SP cosignature/v1 checkpoint payload",
                    }),
                );
            };
            let Some(primary_log_pk) = self.resolve_kt_witness_primary_log_pubkey() else {
                return (
                    503,
                    json!({
                        "error": "kt_witness requires pinned primary log pubkey (MONARCH_FROST_KT_LOG_PUBKEY_HEX or loaded kt_log key)",
                    }),
                );
            };
            let Some(primary_sig_b64) = req
                .primary_checkpoint_sig_b64
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return (
                    400,
                    json!({
                        "error": "kt_witness signing policy requires primary_checkpoint_sig_b64",
                    }),
                );
            };
            let primary_sig_vec = match BASE64.decode(primary_sig_b64.as_bytes()) {
                Ok(v) if v.len() == 64 => v,
                _ => {
                    return (
                        400,
                        json!({
                            "error": "kt_witness primary_checkpoint_sig_b64 must decode to 64 bytes",
                        }),
                    );
                }
            };
            let mut primary_sig = [0u8; 64];
            primary_sig.copy_from_slice(&primary_sig_vec);
            if verify_ed25519_strict_bytes(&primary_log_pk, checkpoint_body, &primary_sig).is_err() {
                return (
                    403,
                    json!({
                        "error": "kt_witness primary log checkpoint signature verification failed",
                        "origin": origin,
                        "tree_size": tree_size,
                    }),
                );
            }

            let mut guard = self
                .kt_witness_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut state_changed = true;
            if let Some(prev) = guard.get(&origin) {
                if tree_size < prev.last_tree_size {
                    return (
                        409,
                        json!({
                            "error": "kt_witness anti-rollback policy rejected tree_size below high-water mark",
                            "origin": origin,
                            "observed_tree_size": tree_size,
                            "high_water_tree_size": prev.last_tree_size,
                        }),
                    );
                }
                if tree_size == prev.last_tree_size {
                    if root_hash != prev.last_root_hash {
                        return (
                            409,
                            json!({
                                "error": "kt_witness anti-equivocation policy rejected conflicting root_hash for tree_size",
                                "origin": origin,
                                "tree_size": tree_size,
                            }),
                        );
                    }
                    state_changed = false;
                } else if prev.last_tree_size > 0 {
                    // Tree grew strictly: MUST verify RFC 6962 consistency proof from
                    // (prev.last_tree_size, prev.last_root_hash) to (tree_size, root_hash).
                    let Some(ref proof_b64_list) = req.consistency_proof_b64 else {
                        return (
                            409,
                            json!({
                                "error": "kt_witness requires RFC 6962 consistency_proof_b64 when advancing tree_size",
                                "origin": origin,
                                "high_water_tree_size": prev.last_tree_size,
                                "observed_tree_size": tree_size,
                            }),
                        );
                    };
                    if proof_b64_list.is_empty() || proof_b64_list.len() > 64 {
                        return (
                            400,
                            json!({
                                "error": "kt_witness consistency_proof_b64 must contain 1..=64 hashes",
                            }),
                        );
                    }
                    let mut proof_hashes = Vec::with_capacity(proof_b64_list.len());
                    for item in proof_b64_list {
                        let Ok(raw) = BASE64.decode(item.trim().as_bytes()) else {
                            return (
                                400,
                                json!({ "error": "invalid base64 hash in consistency_proof_b64" }),
                            );
                        };
                        if raw.len() != 32 {
                            return (
                                400,
                                json!({ "error": "each consistency_proof_b64 hash must be 32 bytes" }),
                            );
                        }
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&raw);
                        proof_hashes.push(arr);
                    }
                    if !verify_rfc6962_consistency_proof(
                        prev.last_tree_size,
                        tree_size,
                        &prev.last_root_hash,
                        &root_hash,
                        &proof_hashes,
                    ) {
                        return (
                            409,
                            json!({
                                "error": "kt_witness RFC 6962 consistency proof verification failed",
                                "origin": origin,
                                "high_water_tree_size": prev.last_tree_size,
                                "observed_tree_size": tree_size,
                            }),
                        );
                    }
                }
            }

            let sig_share = match frost_sign_share(&key_share, entry.nonces, &commitments, &message)
            {
                Ok(s) => s,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            if state_changed {
                let mut updated = guard.clone();
                updated.insert(
                    origin,
                    KtMonotonicState {
                        last_tree_size: tree_size,
                        last_root_hash: root_hash,
                    },
                );
                if let Err(msg) = self.persist_kt_witness_states(&updated) {
                    return (500, json!({ "error": msg }));
                }
                *guard = updated;
            }
            return (
                200,
                json!({
                    "ok": true,
                    "key_id": key_id,
                    "node_id": sig_share.node_id,
                    "sig_share_hex": HEXLOWER.encode(&sig_share.share),
                    "group_pubkey_hex": HEXLOWER.encode(&key_share.group_public_key_bytes()),
                }),
            );
        }

        // Enforce kt_log anti-rollback and anti-equivocation policy atomically across
        // concurrent signing requests (covers KT heads, C2SP checkpoints, DSSE PAE,
        // and SMT directory roots). Persistence MUST be configured and HMAC-authenticated
        // (fails closed on missing persistence or tampered state file). Unrecognized
        // kt_log payloads fail closed, and key-rotation endorsements require admin control.
        // Already-committed historical (tree_size, exact_root_hash) pairs remain re-signable
        // (preventing witness-lag 409 deadlocks) while never lowering the high-water mark
        // and still rejecting any differing root or uncommitted lower tree size.
        if key_id == "kt_log" {
            if let Err(err_resp) = self.ensure_kt_persistence_ready() {
                return err_resp;
            }
            if let Some((tree_size, root_hash)) = extract_kt_tree_state(&message) {
                let mut guard = self
                    .kt_log_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let mut is_historical_exact_match = false;
                if let Some(prev) = guard.kt_state {
                    if tree_size < prev.last_tree_size {
                        match guard.kt_history.get(&tree_size) {
                            Some(committed_root) if *committed_root == root_hash => {
                                is_historical_exact_match = true;
                            }
                            Some(_) => {
                                return (
                                    409,
                                    json!({
                                        "error": "kt_log anti-equivocation policy rejected conflicting root_hash for historical tree_size",
                                        "observed_tree_size": tree_size,
                                        "high_water_tree_size": prev.last_tree_size,
                                    }),
                                );
                            }
                            None => {
                                return (
                                    409,
                                    json!({
                                        "error": "kt_log anti-rollback policy rejected tree_size below high-water mark",
                                        "observed_tree_size": tree_size,
                                        "high_water_tree_size": prev.last_tree_size,
                                    }),
                                );
                            }
                        }
                    } else if tree_size == prev.last_tree_size && root_hash != prev.last_root_hash {
                        return (
                            409,
                            json!({
                                "error": "kt_log anti-equivocation policy rejected conflicting root_hash for tree_size",
                                "tree_size": tree_size,
                            }),
                        );
                    }
                }
                let sig_share =
                    match frost_sign_share(&key_share, entry.nonces, &commitments, &message) {
                        Ok(s) => s,
                        Err(e) => return (400, json!({ "error": e.to_string() })),
                    };
                if !is_historical_exact_match {
                    let new_state = Some(KtMonotonicState {
                        last_tree_size: tree_size,
                        last_root_hash: root_hash,
                    });
                    if guard.kt_state != new_state {
                        let mut updated_hist = guard.kt_history.clone();
                        updated_hist.insert(tree_size, root_hash);
                        while updated_hist.len() > MAX_KT_COMMITTED_HISTORY {
                            let oldest_key = *updated_hist.keys().next().unwrap();
                            updated_hist.remove(&oldest_key);
                        }
                        if let Err(msg) = self.persist_kt_states(
                            new_state,
                            guard.smt_state,
                            &updated_hist,
                            &guard.smt_history,
                        ) {
                            return (500, json!({ "error": msg }));
                        }
                        guard.kt_state = new_state;
                        guard.kt_history = updated_hist;
                    }
                }
                return (
                    200,
                    json!({
                        "ok": true,
                        "key_id": key_id,
                        "node_id": sig_share.node_id,
                        "sig_share_hex": HEXLOWER.encode(&sig_share.share),
                        "group_pubkey_hex": HEXLOWER.encode(&key_share.group_public_key_bytes()),
                    }),
                );
            } else if let Some((smt_size, smt_root)) = extract_kt_smt_state(&message) {
                let mut guard = self
                    .kt_log_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let mut is_historical_exact_match = false;
                if let Some(prev) = guard.smt_state {
                    if smt_size < prev.last_tree_size {
                        match guard.smt_history.get(&smt_size) {
                            Some(committed_root) if *committed_root == smt_root => {
                                is_historical_exact_match = true;
                            }
                            Some(_) => {
                                return (
                                    409,
                                    json!({
                                        "error": "kt_log SMT anti-equivocation policy rejected conflicting smt_root for historical tree_size",
                                        "observed_tree_size": smt_size,
                                        "high_water_tree_size": prev.last_tree_size,
                                    }),
                                );
                            }
                            None => {
                                return (
                                    409,
                                    json!({
                                        "error": "kt_log SMT anti-rollback policy rejected tree_size below high-water mark",
                                        "observed_tree_size": smt_size,
                                        "high_water_tree_size": prev.last_tree_size,
                                    }),
                                );
                            }
                        }
                    } else if smt_size == prev.last_tree_size && smt_root != prev.last_root_hash {
                        return (
                            409,
                            json!({
                                "error": "kt_log SMT anti-equivocation policy rejected conflicting smt_root for tree_size",
                                "tree_size": smt_size,
                            }),
                        );
                    }
                }
                let sig_share =
                    match frost_sign_share(&key_share, entry.nonces, &commitments, &message) {
                        Ok(s) => s,
                        Err(e) => return (400, json!({ "error": e.to_string() })),
                    };
                if !is_historical_exact_match {
                    let new_smt = Some(KtMonotonicState {
                        last_tree_size: smt_size,
                        last_root_hash: smt_root,
                    });
                    if guard.smt_state != new_smt {
                        let mut updated_hist = guard.smt_history.clone();
                        updated_hist.insert(smt_size, smt_root);
                        while updated_hist.len() > MAX_KT_COMMITTED_HISTORY {
                            let oldest_key = *updated_hist.keys().next().unwrap();
                            updated_hist.remove(&oldest_key);
                        }
                        if let Err(msg) = self.persist_kt_states(
                            guard.kt_state,
                            new_smt,
                            &guard.kt_history,
                            &updated_hist,
                        ) {
                            return (500, json!({ "error": msg }));
                        }
                        guard.smt_state = new_smt;
                        guard.smt_history = updated_hist;
                    }
                }
                return (
                    200,
                    json!({
                        "ok": true,
                        "key_id": key_id,
                        "node_id": sig_share.node_id,
                        "sig_share_hex": HEXLOWER.encode(&sig_share.share),
                        "group_pubkey_hex": HEXLOWER.encode(&key_share.group_public_key_bytes()),
                    }),
                );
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

    #[allow(clippy::too_many_arguments)]
    fn sign_edge_cp_bundle_atomic(
        &self,
        key_id: &str,
        key_share: &FrostKeyShare,
        nonces: FrostSigningNonces,
        commitments: &[FrostSigningCommitment],
        message: &[u8],
        site_id: u64,
        next_state: EdgeCpMonotonicState,
    ) -> (u16, JsonValue) {
        let mut guard = self.edge_cp_state.lock().unwrap_or_else(|e| e.into_inner());
        let needs_update = match guard.get(&site_id) {
            Some(prev) if *prev == next_state => false,
            Some(prev) => {
                if prev.last_revision.is_some() && next_state.last_revision.is_none() {
                    return (
                        409,
                        json!({
                            "error": "edge_cp anti-rollback policy rejected bundle omitting previously seen revision",
                            "site_id": site_id,
                            "high_water_revision": prev.last_revision,
                        }),
                    );
                }
                if let (Some(prev_rev), Some(next_rev)) =
                    (prev.last_revision, next_state.last_revision)
                    && next_rev < prev_rev
                {
                    return (
                        409,
                        json!({
                            "error": "edge_cp anti-rollback policy rejected bundle revision below high-water mark",
                            "site_id": site_id,
                            "observed_revision": next_rev,
                            "high_water_revision": prev_rev,
                        }),
                    );
                }
                if next_state.last_generated_at < prev.last_generated_at {
                    return (
                        409,
                        json!({
                            "error": "edge_cp anti-rollback policy rejected bundle generated_at below high-water mark",
                            "site_id": site_id,
                            "observed_generated_at": next_state.last_generated_at,
                            "high_water_generated_at": prev.last_generated_at,
                        }),
                    );
                }
                if next_state.last_exp < prev.last_exp {
                    return (
                        409,
                        json!({
                            "error": "edge_cp anti-rollback policy rejected bundle exp below high-water mark",
                            "site_id": site_id,
                            "observed_exp": next_state.last_exp,
                            "high_water_exp": prev.last_exp,
                        }),
                    );
                }
                if next_state.last_revision == prev.last_revision
                    && next_state.last_generated_at == prev.last_generated_at
                    && next_state.last_etag != prev.last_etag
                {
                    return (
                        409,
                        json!({
                            "error": "edge_cp anti-equivocation policy rejected conflicting etag for identical bundle revision/generated_at",
                            "site_id": site_id,
                            "generated_at": next_state.last_generated_at,
                        }),
                    );
                }
                true
            }
            None => true,
        };

        let sig_share = match frost_sign_share(key_share, nonces, commitments, message) {
            Ok(s) => s,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };

        if needs_update {
            let mut updated = guard.clone();
            updated.insert(site_id, next_state);
            if let Err(msg) = self.persist_edge_cp_states(&updated) {
                return (500, json!({ "error": msg }));
            }
            *guard = updated;
        }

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
}

#[derive(Debug)]
enum EdgeCpPayloadKind<'a> {
    ConfigBundleBody {
        body_sha256_hex: &'a str,
        etag: &'a str,
        exp: &'a str,
        site_id: u64,
    },
    ConfigBundleMeta {
        etag: &'a str,
        exp: &'a str,
        site_id: u64,
    },
    AllowedNonBundle,
}

fn classify_edge_cp_message(message: &[u8]) -> Option<EdgeCpPayloadKind<'_>> {
    let text = std::str::from_utf8(message).ok()?;
    if let Some(rest) = text.strip_prefix("config-bundle-body-v1|") {
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 4 {
            return None;
        }
        let body_sha256_hex = parts[0];
        let etag = parts[1];
        let exp = parts[2];
        let site_id: u64 = parts[3].parse().ok()?;
        if body_sha256_hex.len() != 64
            || !body_sha256_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || etag.is_empty()
            || exp.is_empty()
        {
            return None;
        }
        return Some(EdgeCpPayloadKind::ConfigBundleBody {
            body_sha256_hex,
            etag,
            exp,
            site_id,
        });
    }

    if text.starts_with("sha256-") {
        let parts: Vec<&str> = text.split('|').collect();
        if parts.len() != 3 {
            return None;
        }
        let etag = parts[0];
        let exp = parts[1];
        let site_id: u64 = parts[2].parse().ok()?;
        if etag.len() <= "sha256-".len() || exp.is_empty() {
            return None;
        }
        return Some(EdgeCpPayloadKind::ConfigBundleMeta { etag, exp, site_id });
    }

    if text.starts_with("elektrine-edge-")
        || text.starts_with("elektrine-node-bootstrap-sig-v1\n")
        || text.starts_with("dns-mirror-body-v1|")
    {
        return Some(EdgeCpPayloadKind::AllowedNonBundle);
    }

    None
}

fn parse_edge_timestamp_str(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u64>().ok();
    }
    let body = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .or_else(|| trimmed.strip_suffix("+00:00"))
        .or_else(|| trimmed.strip_suffix("-00:00"))?;
    let main_part = match body.split_once('.') {
        Some((prefix, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            prefix
        }
        None => body,
    };
    let b = main_part.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = std::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let month: u32 = std::str::from_utf8(&b[5..7]).ok()?.parse().ok()?;
    let day: u32 = std::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    let hour: u64 = std::str::from_utf8(&b[11..13]).ok()?.parse().ok()?;
    let minute: u64 = std::str::from_utf8(&b[14..16]).ok()?.parse().ok()?;
    let second: u64 = std::str::from_utf8(&b[17..19]).ok()?.parse().ok()?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + minute * 60 + second.min(59))
}

fn parse_edge_timestamp_json(val: &JsonValue) -> Option<u64> {
    match val {
        JsonValue::Number(n) => n.as_u64(),
        JsonValue::String(s) => parse_edge_timestamp_str(s),
        _ => None,
    }
}

fn is_absent_or_empty_string_field(obj: &serde_json::Map<String, JsonValue>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(JsonValue::Null) => true,
        Some(JsonValue::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

fn is_absent_or_empty_array_field(obj: &serde_json::Map<String, JsonValue>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(JsonValue::Null) => true,
        Some(JsonValue::Array(arr)) => arr.is_empty(),
        _ => false,
    }
}

fn normalize_edge_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return String::new();
    }
    let without_port = if trimmed.starts_with('[') {
        trimmed.rsplit_once("]:").map(|(h, _)| h).unwrap_or(trimmed)
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    without_port
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_edge_platform_host(host: &str) -> bool {
    let bare = normalize_edge_host(host);
    matches!(
        bare.as_str(),
        "elektrine.com" | "elektrine.net" | "elektrine.org"
    ) || bare.ends_with(".elektrine.com")
        || bare.ends_with(".elektrine.net")
        || bare.ends_with(".elektrine.org")
}

fn validate_edge_bundle_json(
    bundle_b64: &str,
    expected_body_sha256: Option<&str>,
    expected_etag: Option<&str>,
    expected_exp: Option<&str>,
    expected_site_id: Option<u64>,
) -> Result<(u64, EdgeCpMonotonicState), (u16, JsonValue)> {
    let decoded = BASE64
        .decode(bundle_b64.as_bytes())
        .map_err(|_| (400, json!({ "error": "invalid base64 in edge_bundle_b64" })))?;
    if decoded.len() > MAX_EDGE_BUNDLE_JSON_BYTES {
        return Err((
            413,
            json!({ "error": "edge_bundle_b64 exceeds 1 MiB ConfigBundle policy limit" }),
        ));
    }

    if let Some(want_sha) = expected_body_sha256 {
        let actual_sha = HEXLOWER.encode(&Sha256::digest(&decoded));
        if !actual_sha.eq_ignore_ascii_case(want_sha) {
            return Err((
                400,
                json!({
                    "error": "edge_bundle_b64 SHA-256 digest does not match signed config-bundle-body-v1 payload"
                }),
            ));
        }
    }

    let parsed: JsonValue = serde_json::from_slice(&decoded)
        .map_err(|_| (400, json!({ "error": "edge_bundle_b64 is not valid JSON" })))?;
    let obj = parsed.as_object().ok_or_else(|| {
        (
            400,
            json!({ "error": "edge_bundle_b64 JSON must be an object" }),
        )
    })?;

    let site_id = obj.get("site_id").and_then(|v| v.as_u64()).ok_or_else(|| {
        (
            400,
            json!({ "error": "ConfigBundle missing integer site_id" }),
        )
    })?;
    if let Some(exp_site) = expected_site_id
        && site_id != exp_site
    {
        return Err((
            400,
            json!({ "error": "ConfigBundle site_id does not match signed message" }),
        ));
    }

    let etag = obj
        .get("etag")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                400,
                json!({ "error": "ConfigBundle missing non-empty etag" }),
            )
        })?;
    if let Some(want_etag) = expected_etag
        && etag != want_etag
    {
        return Err((
            400,
            json!({ "error": "ConfigBundle etag does not match signed message" }),
        ));
    }

    let exp_val = obj
        .get("exp")
        .ok_or_else(|| (400, json!({ "error": "ConfigBundle missing exp" })))?;
    if let Some(want_exp) = expected_exp {
        let matches_exp = match exp_val {
            JsonValue::String(s) => s.trim() == want_exp,
            JsonValue::Number(n) => n.to_string() == want_exp,
            _ => false,
        };
        if !matches_exp {
            return Err((
                400,
                json!({ "error": "ConfigBundle exp does not match signed message" }),
            ));
        }
    }
    let exp_unix = parse_edge_timestamp_json(exp_val)
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            (
                400,
                json!({ "error": "ConfigBundle has invalid exp timestamp" }),
            )
        })?;

    let generated_at_val = obj.get("generated_at").ok_or_else(|| {
        (
            400,
            json!({ "error": "ConfigBundle missing generated_at timestamp" }),
        )
    })?;
    let generated_at_unix = parse_edge_timestamp_json(generated_at_val)
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            (
                400,
                json!({ "error": "ConfigBundle has invalid generated_at timestamp" }),
            )
        })?;
    if generated_at_unix > exp_unix {
        return Err((
            400,
            json!({ "error": "ConfigBundle generated_at exceeds exp timestamp" }),
        ));
    }

    let revision = match obj.get("revision") {
        None | Some(JsonValue::Null) => None,
        Some(v) => Some(v.as_u64().ok_or_else(|| {
            (
                400,
                json!({ "error": "ConfigBundle revision must be an unsigned integer" }),
            )
        })?),
    };

    let origins = obj
        .get("origins")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            (
                400,
                json!({ "error": "ConfigBundle missing origins array" }),
            )
        })?;

    for origin in origins {
        let origin_obj = origin.as_object().ok_or_else(|| {
            (
                400,
                json!({ "error": "ConfigBundle origin entry must be an object" }),
            )
        })?;
        let origin_type = origin_obj
            .get("type")
            .or_else(|| origin_obj.get("origin_type"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase());
        let host_label = origin_obj
            .get("host")
            .and_then(|v| v.as_str())
            .unwrap_or("<unknown>");

        if origin_type.as_deref() == Some("platform") || is_edge_platform_host(host_label) {
            if origin_obj.get("strip_client_ip") != Some(&JsonValue::Bool(true)) {
                return Err((
                    403,
                    json!({
                        "error": "edge_cp policy rejected platform origin with strip_client_ip != true",
                        "host": host_label,
                    }),
                ));
            }
            if origin_obj.get("origin_tls_verify") != Some(&JsonValue::Bool(true)) {
                return Err((
                    403,
                    json!({
                        "error": "edge_cp policy rejected platform origin with origin_tls_verify != true",
                        "host": host_label,
                    }),
                ));
            }
            if !is_absent_or_empty_string_field(origin_obj, "origin_host") {
                return Err((
                    403,
                    json!({
                        "error": "edge_cp policy rejected platform origin with non-empty origin_host",
                        "host": host_label,
                    }),
                ));
            }
            if !is_absent_or_empty_string_field(origin_obj, "origin_url") {
                return Err((
                    403,
                    json!({
                        "error": "edge_cp policy rejected platform origin with non-empty origin_url",
                        "host": host_label,
                    }),
                ));
            }
            if !is_absent_or_empty_string_field(origin_obj, "origin_scheme") {
                return Err((
                    403,
                    json!({
                        "error": "edge_cp policy rejected platform origin with origin_scheme override",
                        "host": host_label,
                    }),
                ));
            }
            if !matches!(origin_obj.get("origin_port"), None | Some(JsonValue::Null)) {
                return Err((
                    403,
                    json!({
                        "error": "edge_cp policy rejected platform origin with origin_port override",
                        "host": host_label,
                    }),
                ));
            }
            if !is_absent_or_empty_string_field(origin_obj, "origin_tls_spki_sha256") {
                return Err((
                    403,
                    json!({
                        "error": "edge_cp policy rejected platform origin with non-empty origin_tls_spki_sha256",
                        "host": host_label,
                    }),
                ));
            }
            if !is_absent_or_empty_array_field(origin_obj, "backup_origin_urls") {
                return Err((
                    403,
                    json!({
                        "error": "edge_cp policy rejected platform origin with non-empty backup_origin_urls",
                        "host": host_label,
                    }),
                ));
            }
        }
    }

    Ok((
        site_id,
        EdgeCpMonotonicState {
            last_revision: revision,
            last_generated_at: generated_at_unix,
            last_exp: exp_unix,
            last_etag: etag.to_string(),
        },
    ))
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

pub fn frost_tls_context_digest_hex(key_id: &str, nonce_id: &[u8; 16], message: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(nonce_id);
    h.update(b"\0");
    h.update(message);
    HEXLOWER.encode(&h.finalize())
}

/// Explicit allowlist of non-tree Key Transparency messages permitted under `kt_log`:
/// - `elektrine-kt-vrf-key-v1` || 32B VRF pubkey (admin control peer ONLY)
/// - `elektrine-kt-stark-vrf-key-v1` || 32B STARK-VRF pubkey (admin control peer ONLY)
/// - `elektrine-kt-endorse-v1` || 32B next log pubkey (admin control peer ONLY)
/// - `elektrine-kt-merkle-leaf-v1:` || 32B BLAKE3 leaf digest (or without colon)
/// - `elektrine-boot-transparency-v1\0<count>\0<head_hash_hex>\0<unix_ts>`
///
/// Bare 32-byte messages without an explicit domain-separated prefix are REJECTED.
pub fn is_allowed_non_tree_kt_message(message: &[u8], peer_is_control: bool) -> bool {
    const VRF_ENDORSE: &[u8] = b"elektrine-kt-vrf-key-v1";
    const STARK_VRF_ENDORSE: &[u8] = b"elektrine-kt-stark-vrf-key-v1";
    const KEY_ENDORSE: &[u8] = b"elektrine-kt-endorse-v1";
    const LEAF_PREFIX_COLON: &[u8] = b"elektrine-kt-merkle-leaf-v1:";
    const LEAF_PREFIX: &[u8] = b"elektrine-kt-merkle-leaf-v1";
    const BOOT_TRANSPARENCY_PREFIX: &[u8] = b"elektrine-boot-transparency-v1\0";

    if peer_is_control
        && ((message.len() == VRF_ENDORSE.len() + 32 && message.starts_with(VRF_ENDORSE))
            || (message.len() == STARK_VRF_ENDORSE.len() + 32
                && message.starts_with(STARK_VRF_ENDORSE))
            || (message.len() == KEY_ENDORSE.len() + 32 && message.starts_with(KEY_ENDORSE)))
    {
        return true;
    }

    if (message.len() == LEAF_PREFIX_COLON.len() + 32 && message.starts_with(LEAF_PREFIX_COLON))
        || (message.len() == LEAF_PREFIX.len() + 32 && message.starts_with(LEAF_PREFIX))
    {
        return true;
    }

    if let Some(rest) = message.strip_prefix(BOOT_TRANSPARENCY_PREFIX)
        && let Ok(text) = std::str::from_utf8(rest)
    {
        let parts: Vec<&str> = text.split('\0').collect();
        if parts.len() == 3 {
            let count_ok = !parts[0].is_empty()
                && parts[0].len() <= 20
                && parts[0].bytes().all(|b| b.is_ascii_digit());
            let hash_ok = parts[1].is_empty()
                || (parts[1].len() == 64 && parts[1].bytes().all(|b| b.is_ascii_hexdigit()));
            let ts_ok = !parts[2].is_empty()
                && parts[2].len() <= 20
                && parts[2].bytes().all(|b| b.is_ascii_digit());
            if count_ok && hash_ok && ts_ok {
                return true;
            }
        }
    }

    false
}

/// Parses `(origin, timestamp_sec, tree_size, root_hash, checkpoint_body_bytes)`
/// from a standard C2SP `cosignature/v1` signed text payload:
/// `"cosignature/v1\ntime <uint>\n<origin>\n<tree_size>\n<base64(32B root)>\n"`
#[allow(clippy::type_complexity)]
pub fn extract_c2sp_cosignature_v1_full(
    message: &[u8],
) -> Option<(String, u64, u64, [u8; 32], &[u8])> {
    let text = std::str::from_utf8(message).ok()?;
    let rest = text.strip_prefix("cosignature/v1\ntime ")?;
    let nl = rest.find('\n')?;
    let ts_str = &rest[..nl];
    if ts_str.is_empty()
        || !ts_str.bytes().all(|b| b.is_ascii_digit())
        || (ts_str.len() > 1 && ts_str.starts_with('0'))
    {
        return None;
    }
    let timestamp_sec: u64 = ts_str.parse().ok()?;
    if timestamp_sec == 0 {
        return None;
    }
    let body = &rest[nl + 1..];
    let (tree_size, root_hash) = parse_c2sp_checkpoint_body(body.as_bytes())?;
    let origin = body.split('\n').next()?.to_string();
    Some((origin, timestamp_sec, tree_size, root_hash, body.as_bytes()))
}

pub fn extract_c2sp_cosignature_v1_state(message: &[u8]) -> Option<(String, u64, u64, [u8; 32])> {
    let (origin, ts, sz, root, _) = extract_c2sp_cosignature_v1_full(message)?;
    Some((origin, ts, sz, root))
}

fn rfc6962_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Verifies an RFC 6962 Section 2.1.4.2 Merkle consistency proof from
/// `(old_size, old_root)` to `(new_size, new_root)` using SHA-256 `0x01 || left || right`.
pub fn verify_rfc6962_consistency_proof(
    old_size: u64,
    new_size: u64,
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if old_size == 0 {
        return proof.is_empty();
    }
    if old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    if proof.is_empty() || proof.len() > 64 {
        return false;
    }

    let mut path = Vec::with_capacity(proof.len() + 1);
    if (old_size & (old_size - 1)) == 0 {
        path.push(*old_root);
    }
    path.extend_from_slice(proof);

    let mut fn_val = old_size - 1;
    let mut sn_val = new_size - 1;
    while (fn_val & 1) == 1 {
        fn_val >>= 1;
        sn_val >>= 1;
    }

    let mut fr = path[0];
    let mut sr = path[0];
    for &c in &path[1..] {
        if sn_val == 0 {
            return false;
        }
        if (fn_val & 1) == 1 || fn_val == sn_val {
            fr = rfc6962_node_hash(&c, &fr);
            sr = rfc6962_node_hash(&c, &sr);
            while (fn_val & 1) == 0 && fn_val != 0 {
                fn_val >>= 1;
                sn_val >>= 1;
            }
        } else {
            sr = rfc6962_node_hash(&sr, &c);
        }
        fn_val >>= 1;
        sn_val >>= 1;
    }

    sn_val == 0 && fr == *old_root && sr == *new_root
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedRrsigPreimage {
    type_covered: u16,
    signer_name: String,
    owner_name: String,
}

fn parse_wire_domain_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut idx = start;
    let mut labels = Vec::new();
    let mut wire_len = 0usize;
    while idx < buf.len() {
        let len = buf[idx] as usize;
        idx += 1;
        wire_len += 1;
        if wire_len > 255 {
            return None;
        }
        if len == 0 {
            return Some((labels.join("."), idx));
        }
        // Reject compression pointers (top 2 bits non-zero) and overlong labels.
        if len > 63 || idx + len > buf.len() {
            return None;
        }
        wire_len += len;
        if wire_len > 255 {
            return None;
        }
        let raw_label = &buf[idx..idx + len];
        if !raw_label.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
            return None;
        }
        let label = std::str::from_utf8(raw_label).ok()?;
        labels.push(label.to_ascii_lowercase());
        idx += len;
    }
    None
}

/// Strictly parses and validates an RFC 4034 Section 6.2 RRSIG signing preimage:
/// RRSIG RDATA header (excluding signature field) followed by one or more canonical
/// wire-format RRs sharing the same owner name, `rr_type == type_covered`, `class == IN(1)`,
/// `ttl == orig_ttl`, and exact `rdlength` boundaries consuming the full buffer.
fn parse_rfc4034_rrsig_preimage(message: &[u8]) -> Option<ParsedRrsigPreimage> {
    if message.len() < 19 {
        return None;
    }
    let type_covered = u16::from_be_bytes([message[0], message[1]]);
    if type_covered == 0 {
        return None;
    }
    let algorithm = message[2];
    if !matches!(algorithm, 13..=16) {
        return None;
    }
    let labels = message[3];
    if labels > 127 {
        return None;
    }
    let orig_ttl = u32::from_be_bytes(message[4..8].try_into().ok()?);
    let sig_exp = u32::from_be_bytes(message[8..12].try_into().ok()?);
    let sig_inc = u32::from_be_bytes(message[12..16].try_into().ok()?);
    if sig_exp <= sig_inc {
        return None;
    }

    let (signer_name, mut idx) = parse_wire_domain_name(message, 18)?;
    if signer_name.is_empty() || idx >= message.len() {
        return None;
    }

    let mut rr_count = 0usize;
    let mut canonical_owner: Option<String> = None;

    while idx < message.len() {
        let (owner, next_idx) = parse_wire_domain_name(message, idx)?;
        if owner.is_empty() {
            return None;
        }
        // Owner must belong to signer_name zone (exact match or subdomain).
        let in_zone = owner == signer_name
            || (owner.len() > signer_name.len()
                && owner.ends_with(signer_name.as_str())
                && owner.as_bytes()[owner.len() - signer_name.len() - 1] == b'.');
        if !in_zone {
            return None;
        }
        if let Some(ref first_owner) = canonical_owner {
            if *first_owner != owner {
                return None;
            }
        } else {
            canonical_owner = Some(owner);
        }

        // Fixed RR header after owner: TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes.
        if next_idx + 10 > message.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([message[next_idx], message[next_idx + 1]]);
        let rr_class = u16::from_be_bytes([message[next_idx + 2], message[next_idx + 3]]);
        let rr_ttl = u32::from_be_bytes(message[next_idx + 4..next_idx + 8].try_into().ok()?);
        let rdlength = u16::from_be_bytes([message[next_idx + 8], message[next_idx + 9]]) as usize;
        if rr_type != type_covered || rr_class != 1 || rr_ttl != orig_ttl {
            return None;
        }
        let rdata_start = next_idx + 10;
        let rdata_end = rdata_start.checked_add(rdlength)?;
        if rdata_end > message.len() {
            return None;
        }
        idx = rdata_end;
        rr_count += 1;
    }

    if rr_count == 0 || idx != message.len() {
        return None;
    }
    Some(ParsedRrsigPreimage {
        type_covered,
        signer_name,
        owner_name: canonical_owner?,
    })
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

    fn temp_kt_state_path(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "monarch-kt-state-{label}-{}-{nanos}.json",
            std::process::id()
        ))
    }

    fn frost_state_with_temp_kt(label: &str) -> (MonarchFrostState, PathBuf) {
        let path = temp_kt_state_path(label);
        let _ = fs::remove_file(&path);
        let key = Zeroizing::new([0x7Au8; 32]);
        let st = MonarchFrostState::new_with_kt_state_persistence(
            DEFAULT_BLIND_ORACLE_RPS,
            DEFAULT_BLIND_ORACLE_BURST,
            path.clone(),
            key,
        );
        (st, path)
    }

    fn register_dkg_cluster_identities(nodes: &[MonarchFrostState]) {
        let pks: Vec<(u16, [u8; 32])> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| ((i + 1) as u16, n.dkg_identity_pubkey_bytes()))
            .collect();
        for node in nodes {
            for &(nid, pk) in &pks {
                node.register_dkg_peer_identity(nid, pk);
            }
        }
    }

    #[test]
    fn frost_state_two_round_sign_burns_nonce_and_produces_valid_signature() {
        let ceremony = generate_frost_ceremony("edge_cp", 2, 3).expect("ceremony");
        let mut n1 = MonarchFrostState::default();
        let mut n2 = MonarchFrostState::default();
        let mut n3 = MonarchFrostState::default();

        n1.unseal_token(&ceremony.node_tokens[0].1, false).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1, false).unwrap();
        n3.unseal_token(&ceremony.node_tokens[2].1, false).unwrap();

        // edge_cp defaults CLOSED on the oracle plane unless explicitly allowlisted.
        let mut blocked_r1 = serde_json::to_vec(&json!({"key_id": "edge_cp"})).unwrap();
        assert_eq!(n1.handle_commit(&mut blocked_r1, false).0, 403);

        n1.set_allowed_oracle_keys(&["edge_cp"]);
        n2.set_allowed_oracle_keys(&["edge_cp"]);
        n3.set_allowed_oracle_keys(&["edge_cp"]);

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
        let (n1, p1) = frost_state_with_temp_kt("dkg-1");
        let (n2, p2) = frost_state_with_temp_kt("dkg-2");
        let (n3, p3) = frost_state_with_temp_kt("dkg-3");
        let nodes = [n1, n2, n3];
        register_dkg_cluster_identities(&nodes);

        // Phase 1: Zero-dealer 2-of-3 DKG across 3 independent nodes with authenticated X25519-sealed Round-2 shares.
        let mut sids = Vec::new();
        let mut r1_pkgs = Vec::new();
        let mut peer_tpks = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({
                "key_id": "kt_log",
                "ceremony_id": "ceremony-init-001",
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
                "transport_pubkey_sig_hex": resp["transport_pubkey_sig_hex"].as_str().unwrap(),
                "commitments_digest_hex": resp["commitments_digest_hex"].as_str().unwrap(),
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
                assert!(
                    sh.get("share_hex").is_none(),
                    "must never emit plaintext share_hex"
                );
                assert!(sh.get("encrypted_share_hex").is_some());
                assert!(sh.get("sender_transport_pubkey_sig_hex").is_some());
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
                "ceremony_id": "ceremony-refresh-002",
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
                "transport_pubkey_sig_hex": resp["transport_pubkey_sig_hex"].as_str().unwrap(),
                "commitments_digest_hex": resp["commitments_digest_hex"].as_str().unwrap(),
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

        let _ = fs::remove_file(&p1);
        let _ = fs::remove_file(&p2);
        let _ = fs::remove_file(&p3);
    }

    #[test]
    fn kt_log_policy_rejects_rollback_and_split_view_equivocation() {
        let ceremony = generate_frost_ceremony("kt_log", 2, 3).unwrap();
        let (n1, p1) = frost_state_with_temp_kt("kt-pol-1");
        let (n2, p2) = frost_state_with_temp_kt("kt-pol-2");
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
        let dsse_10_a = format!(
            "DSSEv1 {} {} {} {}",
            ptype.len(),
            ptype,
            cp_10_a.len(),
            cp_10_a
        );
        assert_eq!(sign_on_n1(dsse_10_a.as_bytes()).0, 200);

        // 4. Split-view equivocation: tree_size=10 with DIFFERENT root_b -> 409 REJECTED!
        let cp_10_b = format!("elektrine.com/kt/v1\n10\n{}\n", BASE64.encode(&root_b));
        let (eq_st, eq_resp) = sign_on_n1(cp_10_b.as_bytes());
        assert_eq!(eq_st, 409);
        assert!(
            eq_resp["error"]
                .as_str()
                .unwrap()
                .contains("anti-equivocation")
        );

        // 5. Rollback to tree_size=9 -> 409 REJECTED!
        let cp_9 = format!("elektrine.com/kt/v1\n9\n{}\n", BASE64.encode(&root_a));
        let (rb_st, rb_resp) = sign_on_n1(cp_9.as_bytes());
        assert_eq!(rb_st, 409);
        assert!(rb_resp["error"].as_str().unwrap().contains("anti-rollback"));

        // 6. Legitimate advance to tree_size=11, root_c -> ALLOWED.
        //    Re-signing the ALREADY-COMMITTED historical (10, root_a) succeeds (fixes witness-lag
        //    409 deadlock), while conflicting (10, root_b) and uncommitted (9, root_a) STILL fail 409!
        let cp_11_c = format!("elektrine.com/kt/v1\n11\n{}\n", BASE64.encode(&root_c));
        assert_eq!(sign_on_n1(cp_11_c.as_bytes()).0, 200);
        assert_eq!(sign_on_n1(cp_10_a.as_bytes()).0, 200);
        assert_eq!(sign_on_n1(cp_10_b.as_bytes()).0, 409);
        assert_eq!(sign_on_n1(cp_9.as_bytes()).0, 409);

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
        n1.unseal_token(&rel_ceremony.node_tokens[0].1, false)
            .unwrap();
        let mut rel_c = serde_json::to_vec(&json!({"key_id": "release"})).unwrap();
        assert_eq!(n1.handle_commit(&mut rel_c, false).0, 403);
        let mut rel_c_admin = serde_json::to_vec(&json!({"key_id": "release"})).unwrap();
        assert_eq!(n1.handle_commit(&mut rel_c_admin, true).0, 200);

        // 12. Bare 32-byte arbitrary messages and non-control VRF endorsements MUST be rejected!
        assert_eq!(sign_on_n1(&[0x42u8; 32]).0, 400);
        let mut vrf_endorse = b"elektrine-kt-vrf-key-v1".to_vec();
        vrf_endorse.extend_from_slice(&[0x77u8; 32]);
        assert_eq!(sign_on_n1(&vrf_endorse).0, 400);

        // Domain-separated leaf digest and boot-transparency payloads are allowed on oracle signing;
        // VRF key endorsement is allowed ONLY on admin control peer.
        let mut leaf_msg = b"elektrine-kt-merkle-leaf-v1:".to_vec();
        leaf_msg.extend_from_slice(&[0x42u8; 32]);
        assert_eq!(sign_on_n1(&leaf_msg).0, 200);
        let bt_msg = format!(
            "elektrine-boot-transparency-v1\012\0{}\01700000000",
            "a".repeat(64)
        );
        assert_eq!(sign_on_n1(bt_msg.as_bytes()).0, 200);

        // Control peer can sign VRF endorsement.
        let mut c1_ctrl = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (_, c1_c) = n1.handle_commit(&mut c1_ctrl, true);
        let mut c2_ctrl = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (_, c2_c) = n2.handle_commit(&mut c2_ctrl, true);
        let wire_ctrl = json!([
            {"node_id": c1_c["node_id"], "hiding_hex": c1_c["hiding_hex"], "binding_hex": c1_c["binding_hex"]},
            {"node_id": c2_c["node_id"], "hiding_hex": c2_c["hiding_hex"], "binding_hex": c2_c["binding_hex"]}
        ]);
        let mut vrf_ctrl_b = serde_json::to_vec(&json!({
            "key_id": "kt_log",
            "nonce_id": c1_c["nonce_id"],
            "message_b64": BASE64.encode(&vrf_endorse),
            "commitments": wire_ctrl
        }))
        .unwrap();
        assert_eq!(n1.handle_sign(&mut vrf_ctrl_b, true).0, 200);

        // Control peer can also sign STARK-VRF key endorsement; non-control peer MUST be rejected!
        let mut stark_vrf_endorse = b"elektrine-kt-stark-vrf-key-v1".to_vec();
        stark_vrf_endorse.extend_from_slice(&[0x88u8; 32]);
        assert_eq!(sign_on_n1(&stark_vrf_endorse).0, 400);
        let mut c1_sv = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (_, c1_s) = n1.handle_commit(&mut c1_sv, true);
        let mut c2_sv = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (_, c2_s) = n2.handle_commit(&mut c2_sv, true);
        let wire_sv = json!([
            {"node_id": c1_s["node_id"], "hiding_hex": c1_s["hiding_hex"], "binding_hex": c1_s["binding_hex"]},
            {"node_id": c2_s["node_id"], "hiding_hex": c2_s["hiding_hex"], "binding_hex": c2_s["binding_hex"]}
        ]);
        let mut sv_ctrl_b = serde_json::to_vec(&json!({
            "key_id": "kt_log",
            "nonce_id": c1_s["nonce_id"],
            "message_b64": BASE64.encode(&stark_vrf_endorse),
            "commitments": wire_sv
        }))
        .unwrap();
        assert_eq!(n1.handle_sign(&mut sv_ctrl_b, true).0, 200);

        let mut status = json!({});
        n1.populate_status_fields(&mut status);
        assert_eq!(status["kt_log_high_water_tree_size"], 11);
        let _ = fs::remove_file(&p1);
        let _ = fs::remove_file(&p2);
    }

    #[test]
    fn frost_tls_cert_policy_enforces_rfc8446_preimage() {
        let ceremony = generate_frost_ceremony("tls_cert", 2, 3).unwrap();
        let n1 = MonarchFrostState::default();
        let n2 = MonarchFrostState::default();
        n1.unseal_token(&ceremony.node_tokens[0].1, false).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1, false).unwrap();

        let sign_tls = |msg: &[u8]| -> (u16, JsonValue) {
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
            }))
            .unwrap();
            n1.handle_sign(&mut body, false)
        };

        // 1. Arbitrary non-TLS message is rejected with 400.
        assert_eq!(sign_tls(b"not a tls certificate verify").0, 400);

        // 2. Valid RFC 8446 server CertificateVerify preimage succeeds (200).
        let transcript_hash = [0x5Au8; 32];
        let preimage =
            elektrine_core::build_tls13_server_cert_verify_preimage(&transcript_hash).unwrap();
        assert_eq!(sign_tls(&preimage).0, 200);
    }

    #[test]
    fn frost_dnssec_policy_gate_validates_full_rrset_and_blocks_locked_rrsets() {
        let ceremony = generate_frost_ceremony("dnssec", 2, 3).unwrap();
        let mut n1 = MonarchFrostState::default();
        let mut n2 = MonarchFrostState::default();
        n1.set_locked_dnssec_domains(&["elektrine.com"]);
        n1.unseal_token(&ceremony.node_tokens[0].1, false).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1, false).unwrap();

        // dnssec defaults CLOSED on oracle plane before explicit allowlist.
        let mut blocked_c = serde_json::to_vec(&json!({"key_id": "dnssec"})).unwrap();
        assert_eq!(n1.handle_commit(&mut blocked_c, false).0, 403);

        n1.set_allowed_oracle_keys(&["dnssec"]);
        n2.set_allowed_oracle_keys(&["dnssec"]);
        n1.set_allowed_dnssec_domains(&["example.org", "elektrine.com"]);
        n2.set_allowed_dnssec_domains(&["example.org", "elektrine.com"]);

        let encode_name = |domain: &str| -> Vec<u8> {
            let mut out = Vec::new();
            for label in domain.split('.').filter(|s| !s.is_empty()) {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out
        };

        let make_rrsig_preimage =
            |signer: &str, owner: &str, rr_type: u16, alg: u8, exp: u32, inc: u32| -> Vec<u8> {
                let mut buf = Vec::new();
                buf.extend_from_slice(&rr_type.to_be_bytes());
                buf.push(alg);
                buf.push(2);
                buf.extend_from_slice(&300u32.to_be_bytes()); // orig_ttl
                buf.extend_from_slice(&exp.to_be_bytes());
                buf.extend_from_slice(&inc.to_be_bytes());
                buf.extend_from_slice(&12345u16.to_be_bytes());
                buf.extend_from_slice(&encode_name(signer));
                // Canonical RR: owner | type | class(1) | ttl(300) | rdlength(4) | rdata(4B)
                buf.extend_from_slice(&encode_name(owner));
                buf.extend_from_slice(&rr_type.to_be_bytes());
                buf.extend_from_slice(&1u16.to_be_bytes());
                buf.extend_from_slice(&300u32.to_be_bytes());
                buf.extend_from_slice(&4u16.to_be_bytes());
                buf.extend_from_slice(&[192, 0, 2, 1]);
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

        // Invalid / malformed payloads fail closed (400).
        assert_eq!(sign_dns(b"short", false), 400);
        // Unsupported algorithm (e.g. 5 = RSASHA1) rejected (400).
        assert_eq!(
            sign_dns(
                &make_rrsig_preimage(
                    "example.org",
                    "example.org",
                    1,
                    5,
                    1_800_000_000,
                    1_700_000_000
                ),
                false
            ),
            400
        );
        // sig_exp <= sig_inc rejected (400).
        assert_eq!(
            sign_dns(
                &make_rrsig_preimage(
                    "example.org",
                    "example.org",
                    1,
                    15,
                    1_700_000_000,
                    1_700_000_000
                ),
                false
            ),
            400
        );
        // Trailing garbage after canonical RRset rejected (400).
        let mut with_garbage = make_rrsig_preimage(
            "example.org",
            "example.org",
            1,
            15,
            1_800_000_000,
            1_700_000_000,
        );
        with_garbage.push(0xFF);
        assert_eq!(sign_dns(&with_garbage, false), 400);
        // Root signer_name "" rejected (400).
        assert_eq!(
            sign_dns(
                &make_rrsig_preimage("", "example.org", 1, 15, 1_800_000_000, 1_700_000_000),
                false
            ),
            400
        );

        // Unlocked domain valid canonical RRset succeeds for non-control peer (200).
        assert_eq!(
            sign_dns(
                &make_rrsig_preimage(
                    "example.org",
                    "example.org",
                    1,
                    15,
                    1_800_000_000,
                    1_700_000_000
                ),
                false
            ),
            200
        );

        // Locked domain blocks non-control signing of A(1), NS(2), CNAME(5), SOA(6), MX(15), TXT(16), AAAA(28), SVCB(64), HTTPS(65), etc.
        for rr_type in [1u16, 2, 5, 6, 15, 16, 28, 43, 48, 52, 64, 65, 257] {
            assert_eq!(
                sign_dns(
                    &make_rrsig_preimage(
                        "elektrine.com",
                        "elektrine.com",
                        rr_type,
                        15,
                        1_800_000_000,
                        1_700_000_000
                    ),
                    false
                ),
                403,
                "expected locked domain RR type {rr_type} to be blocked for non-control caller"
            );
        }
        // Subdomain of locked domain is also blocked for non-control caller.
        assert_eq!(
            sign_dns(
                &make_rrsig_preimage(
                    "sub.elektrine.com",
                    "sub.elektrine.com",
                    1,
                    15,
                    1_800_000_000,
                    1_700_000_000
                ),
                false
            ),
            403
        );
        // Admin control peer signing of MX(15) and A(1) on locked domain is allowed (200).
        assert_eq!(
            sign_dns(
                &make_rrsig_preimage(
                    "elektrine.com",
                    "elektrine.com",
                    15,
                    15,
                    1_800_000_000,
                    1_700_000_000
                ),
                true
            ),
            200
        );
        assert_eq!(
            sign_dns(
                &make_rrsig_preimage(
                    "elektrine.com",
                    "elektrine.com",
                    1,
                    15,
                    1_800_000_000,
                    1_700_000_000
                ),
                true
            ),
            200
        );
        // Unlisted zone not in allowed_dnssec_domains fails closed for non-control caller (403).
        assert_eq!(
            sign_dns(
                &make_rrsig_preimage(
                    "unlisted.net",
                    "unlisted.net",
                    1,
                    15,
                    1_800_000_000,
                    1_700_000_000
                ),
                false
            ),
            403
        );
    }

    #[test]
    fn dkg_rejects_coordinator_mitm_transport_pubkey_substitution_in_round2_and_finalize() {
        let nodes = [
            MonarchFrostState::default(),
            MonarchFrostState::default(),
            MonarchFrostState::default(),
        ];

        // 1. Without registered peer identities, Round 2 MUST fail closed (403).
        let mut sids = Vec::new();
        let mut r1_pkgs = Vec::new();
        let mut peer_tpks = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({
                "key_id": "edge_cp",
                "ceremony_id": "mitm-test-1",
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
                "transport_pubkey_sig_hex": resp["transport_pubkey_sig_hex"].as_str().unwrap(),
                "commitments_digest_hex": resp["commitments_digest_hex"].as_str().unwrap(),
            }));
            r1_pkgs.push(resp["round1_package"].clone());
        }

        let mut unreg_r2 = serde_json::to_vec(&json!({
            "session_id": sids[0],
            "peer_transport_pubkeys": peer_tpks,
        }))
        .unwrap();
        assert_eq!(nodes[0].handle_dkg_round2(&mut unreg_r2, true).0, 403);

        // Register all 3 real peer identities across the cluster.
        register_dkg_cluster_identities(&nodes);

        // 2. Compromised coordinator substituting its own X25519 key in Round 2 MUST fail (403).
        let evil_kp = FrostDkgTransportKeypair::generate().unwrap();
        let evil_pk_hex = HEXLOWER.encode(&evil_kp.public_key_bytes());
        let mut mitm_peer_tpks = peer_tpks.clone();
        mitm_peer_tpks[1]["transport_pubkey_hex"] = json!(evil_pk_hex);
        let mut mitm_r2 = serde_json::to_vec(&json!({
            "session_id": sids[0],
            "peer_transport_pubkeys": mitm_peer_tpks,
        }))
        .unwrap();
        assert_eq!(nodes[0].handle_dkg_round2(&mut mitm_r2, true).0, 403);

        // Run honest Round 2 on all 3 nodes.
        let mut all_shares = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({
                "session_id": sids[idx],
                "peer_transport_pubkeys": peer_tpks,
            }))
            .unwrap();
            let (st, resp) = node.handle_dkg_round2(&mut body, true);
            assert_eq!(st, 200);
            all_shares.extend(resp["shares"].as_array().unwrap().iter().cloned());
        }

        // 3. Compromised coordinator forging an X25519 share to node 1 in Finalize
        //    under its own `sender_transport_pubkey_hex` MUST fail closed (403) BEFORE decryption!
        let mut mine_for_1: Vec<JsonValue> = all_shares
            .iter()
            .filter(|s| s["recipient_id"].as_u64() == Some(1))
            .cloned()
            .collect();
        let node1_tpk =
            decode_32_hex(peer_tpks[0]["transport_pubkey_hex"].as_str().unwrap()).unwrap();
        let (forged_nonce, forged_ct) =
            frost_dkg_seal_share(&evil_kp, &node1_tpk, "edge_cp", 2, 1, &[0x11u8; 32]).unwrap();
        for sh in &mut mine_for_1 {
            if sh["sender_id"].as_u64() == Some(2) {
                sh["sender_transport_pubkey_hex"] = json!(evil_pk_hex);
                sh["nonce_hex"] = json!(HEXLOWER.encode(&forged_nonce));
                sh["encrypted_share_hex"] = json!(HEXLOWER.encode(&forged_ct));
            }
        }
        let mut mitm_fin = serde_json::to_vec(&json!({
            "session_id": sids[0],
            "round1_packages": r1_pkgs,
            "received_shares": mine_for_1,
        }))
        .unwrap();
        let (fst, fresp) = nodes[0].handle_dkg_finalize(&mut mitm_fin, true);
        assert_eq!(fst, 403);
        assert!(fresp["error"].as_str().unwrap().contains("MITM"));
    }

    #[test]
    fn frost_policy_defaults_closed_and_kt_log_persists_authenticated_anti_rollback_state() {
        // 1. Default MonarchFrostState denies oracle signing for edge_cp, dkim, dnssec, and unknown keys.
        let default_node = MonarchFrostState::default();
        for key_id in ["edge_cp", "dkim", "dnssec", "custom_unlisted"] {
            let cer = generate_frost_ceremony(key_id, 2, 3).unwrap();
            default_node
                .unseal_token(&cer.node_tokens[0].1, false)
                .unwrap();
            let mut body = serde_json::to_vec(&json!({"key_id": key_id})).unwrap();
            assert_eq!(
                default_node.handle_commit(&mut body, false).0,
                403,
                "expected {key_id} to default closed on oracle plane"
            );
        }

        // 2. Payload validation on explicitly allowlisted edge_cp and dkim.
        let mut strict_node = MonarchFrostState::default();
        let mut peer_node = MonarchFrostState::default();
        strict_node.set_allowed_oracle_keys(&["edge_cp", "dkim"]);
        peer_node.set_allowed_oracle_keys(&["edge_cp", "dkim"]);
        for key_id in ["edge_cp", "dkim"] {
            let cer = generate_frost_ceremony(key_id, 2, 3).unwrap();
            strict_node
                .unseal_token(&cer.node_tokens[0].1, false)
                .unwrap();
            peer_node
                .unseal_token(&cer.node_tokens[1].1, false)
                .unwrap();
        }
        let sign_once = |kid: &str, msg: &[u8]| -> u16 {
            let mut b1 = serde_json::to_vec(&json!({"key_id": kid})).unwrap();
            let (_, c1) = strict_node.handle_commit(&mut b1, false);
            let mut b2 = serde_json::to_vec(&json!({"key_id": kid})).unwrap();
            let (_, c2) = peer_node.handle_commit(&mut b2, false);
            let coms = json!([
                {"node_id": c1["node_id"], "hiding_hex": c1["hiding_hex"], "binding_hex": c1["binding_hex"]},
                {"node_id": c2["node_id"], "hiding_hex": c2["hiding_hex"], "binding_hex": c2["binding_hex"]}
            ]);
            let mut s = serde_json::to_vec(&json!({
                "key_id": kid,
                "nonce_id": c1["nonce_id"],
                "message_b64": BASE64.encode(msg),
                "commitments": coms,
            }))
            .unwrap();
            strict_node.handle_sign(&mut s, false).0
        };
        assert_eq!(sign_once("edge_cp", b"arbitrary-unprefixed-payload"), 400);
        assert_eq!(sign_once("edge_cp", b"elektrine-edge-bundle-v1:test"), 200);
        assert_eq!(sign_once("dkim", b"not-32-bytes"), 400);
        assert_eq!(sign_once("dkim", &[0x5Au8; 32]), 200);

        // 3. kt_log FAILS CLOSED (503) when persistence is not configured.
        let kt_cer = generate_frost_ceremony("kt_log", 2, 3).unwrap();
        let volatile_n1 = MonarchFrostState::default();
        let volatile_n2 = MonarchFrostState::default();
        volatile_n1
            .unseal_token(&kt_cer.node_tokens[0].1, false)
            .unwrap();
        volatile_n2
            .unseal_token(&kt_cer.node_tokens[1].1, false)
            .unwrap();
        let mut vc1_b = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (_, vc1) = volatile_n1.handle_commit(&mut vc1_b, false);
        let mut vc2_b = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (_, vc2) = volatile_n2.handle_commit(&mut vc2_b, false);
        let cp_1 = format!("elektrine.com/kt/v1\n1\n{}\n", BASE64.encode(&[0x11u8; 32]));
        let mut vs_b = serde_json::to_vec(&json!({
            "key_id": "kt_log",
            "nonce_id": vc1["nonce_id"],
            "message_b64": BASE64.encode(cp_1.as_bytes()),
            "commitments": [
                {"node_id": vc1["node_id"], "hiding_hex": vc1["hiding_hex"], "binding_hex": vc1["binding_hex"]},
                {"node_id": vc2["node_id"], "hiding_hex": vc2["hiding_hex"], "binding_hex": vc2["binding_hex"]}
            ],
        }))
        .unwrap();
        assert_eq!(volatile_n1.handle_sign(&mut vs_b, false).0, 503);

        // 4. Authenticated kt_log state persists across restart and rejects rollback AND tampering!
        let state_path = temp_kt_state_path("persist-tamper");
        let _ = fs::remove_file(&state_path);
        let hmac_key = Zeroizing::new([0x3Cu8; 32]);

        let make_persisted = || {
            let n = MonarchFrostState::new_with_kt_state_persistence(
                DEFAULT_BLIND_ORACLE_RPS,
                DEFAULT_BLIND_ORACLE_BURST,
                state_path.clone(),
                hmac_key.clone(),
            );
            n.unseal_token(&kt_cer.node_tokens[0].1, false).unwrap();
            n
        };
        let sign_kt = |node: &MonarchFrostState, msg: &[u8]| -> u16 {
            let mut b1 = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
            let (_, c1) = node.handle_commit(&mut b1, false);
            let mut b2 = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
            let (_, c2) = volatile_n2.handle_commit(&mut b2, false);
            let mut s = serde_json::to_vec(&json!({
                "key_id": "kt_log",
                "nonce_id": c1["nonce_id"],
                "message_b64": BASE64.encode(msg),
                "commitments": [
                    {"node_id": c1["node_id"], "hiding_hex": c1["hiding_hex"], "binding_hex": c1["binding_hex"]},
                    {"node_id": c2["node_id"], "hiding_hex": c2["hiding_hex"], "binding_hex": c2["binding_hex"]}
                ],
            }))
            .unwrap();
            node.handle_sign(&mut s, false).0
        };

        let first_boot = make_persisted();
        let cp_10 = format!(
            "elektrine.com/kt/v1\n10\n{}\n",
            BASE64.encode(&[0xAAu8; 32])
        );
        assert_eq!(sign_kt(&first_boot, cp_10.as_bytes()), 200);

        // Simulated restart with same authenticated state file: tree_size=9 MUST be rejected (409)!
        let second_boot = make_persisted();
        let cp_9 = format!("elektrine.com/kt/v1\n9\n{}\n", BASE64.encode(&[0xBBu8; 32]));
        assert_eq!(sign_kt(&second_boot, cp_9.as_bytes()), 409);
        let cp_11 = format!(
            "elektrine.com/kt/v1\n11\n{}\n",
            BASE64.encode(&[0xCCu8; 32])
        );
        assert_eq!(sign_kt(&second_boot, cp_11.as_bytes()), 200);

        // Tampering with the persisted file (lowering tree_size without valid HMAC) MUST fail closed (500)!
        let mut raw_val: JsonValue =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        raw_val["kt_state"]["last_tree_size"] = json!(1);
        fs::write(&state_path, serde_json::to_vec(&raw_val).unwrap()).unwrap();

        let tampered_boot = make_persisted();
        let cp_12 = format!(
            "elektrine.com/kt/v1\n12\n{}\n",
            BASE64.encode(&[0xDDu8; 32])
        );
        assert_eq!(sign_kt(&tampered_boot, cp_12.as_bytes()), 500);

        let _ = fs::remove_file(&state_path);
    }

    #[test]
    fn edge_cp_policy_enforces_platform_invariants_allows_customer_strip_false_and_persists_anti_rollback()
     {
        let ceremony = generate_frost_ceremony("edge_cp", 2, 3).unwrap();
        let state_path = temp_kt_state_path("edge-cp-policy");
        let _ = fs::remove_file(&state_path);
        let hmac_key = Zeroizing::new([0x5Bu8; 32]);

        let make_node = |token: &str| {
            let mut n = MonarchFrostState::new_with_edge_cp_state_persistence(
                DEFAULT_BLIND_ORACLE_RPS,
                DEFAULT_BLIND_ORACLE_BURST,
                state_path.clone(),
                hmac_key.clone(),
            );
            n.set_allowed_oracle_keys(&["edge_cp"]);
            n.unseal_token(token, false).unwrap();
            n
        };

        let n1 = make_node(&ceremony.node_tokens[0].1);
        let mut n2 = MonarchFrostState::default();
        n2.set_allowed_oracle_keys(&["edge_cp"]);
        n2.unseal_token(&ceremony.node_tokens[1].1, false).unwrap();

        let sign_edge_cp = |node: &MonarchFrostState,
                            msg: &[u8],
                            bundle_b64: Option<&str>|
         -> (u16, JsonValue) {
            let mut b1 = serde_json::to_vec(&json!({"key_id": "edge_cp"})).unwrap();
            let (_, c1) = node.handle_commit(&mut b1, false);
            let mut b2 = serde_json::to_vec(&json!({"key_id": "edge_cp"})).unwrap();
            let (_, c2) = n2.handle_commit(&mut b2, false);
            let mut req = json!({
                "key_id": "edge_cp",
                "nonce_id": c1["nonce_id"],
                "message_b64": BASE64.encode(msg),
                "commitments": [
                    {"node_id": c1["node_id"], "hiding_hex": c1["hiding_hex"], "binding_hex": c1["binding_hex"]},
                    {"node_id": c2["node_id"], "hiding_hex": c2["hiding_hex"], "binding_hex": c2["binding_hex"]}
                ]
            });
            if let Some(b64) = bundle_b64 {
                req["edge_bundle_b64"] = json!(b64);
            }
            let mut body = serde_json::to_vec(&req).unwrap();
            node.handle_sign(&mut body, false)
        };

        let build_bundle = |site_id: u64,
                            revision: Option<u64>,
                            generated_at: &str,
                            exp: &str,
                            etag: &str,
                            origins: JsonValue|
         -> (Vec<u8>, String, String, String) {
            let mut obj = json!({
                "site_id": site_id,
                "generated_at": generated_at,
                "exp": exp,
                "etag": etag,
                "origins": origins,
            });
            if let Some(rev) = revision {
                obj["revision"] = json!(rev);
            }
            let raw = serde_json::to_vec(&obj).unwrap();
            let sha = HEXLOWER.encode(&Sha256::digest(&raw));
            let b64 = BASE64.encode(&raw);
            let body_msg = format!("config-bundle-body-v1|{sha}|{etag}|{exp}|{site_id}");
            let meta_msg = format!("{etag}|{exp}|{site_id}");
            (raw, b64, body_msg, meta_msg)
        };

        // 1. Valid bundle with platform origin (hardened) + customer origin (strip_client_ip: false allowed!).
        let valid_origins = json!([
            {
                "host": "elektrine.com",
                "type": "platform",
                "strip_client_ip": true,
                "origin_tls_verify": true
            },
            {
                "host": "customer.example.org",
                "type": "public",
                "strip_client_ip": false,
                "origin_tls_verify": false,
                "origin_host": "origin.example.org",
                "backup_origin_urls": ["https://backup.example.org"]
            }
        ]);
        let (_, b64_1, body_msg_1, meta_msg_1) = build_bundle(
            1,
            Some(10),
            "2026-12-26T10:00:00Z",
            "2026-12-26T10:05:00Z",
            "sha256-aaaa1111",
            valid_origins.clone(),
        );

        // Missing edge_bundle_b64 for config-bundle-body-v1 or metadata payload MUST fail closed (400).
        assert_eq!(sign_edge_cp(&n1, body_msg_1.as_bytes(), None).0, 400);
        assert_eq!(sign_edge_cp(&n1, meta_msg_1.as_bytes(), None).0, 400);

        // Dual-sign metadata + body for the exact same bundle both succeed (idempotent!).
        assert_eq!(
            sign_edge_cp(&n1, meta_msg_1.as_bytes(), Some(&b64_1)).0,
            200
        );
        assert_eq!(
            sign_edge_cp(&n1, body_msg_1.as_bytes(), Some(&b64_1)).0,
            200
        );

        // Mismatched SHA-256 (rooted origin passes clean bundle in edge_bundle_b64 while signing tampered body hash) -> 400.
        let forged_body_msg = format!(
            "config-bundle-body-v1|{}|sha256-aaaa1111|2026-12-26T10:05:00Z|1",
            "f".repeat(64)
        );
        assert_eq!(
            sign_edge_cp(&n1, forged_body_msg.as_bytes(), Some(&b64_1)).0,
            400
        );

        // 2. Platform origin downgrade attempts MUST ALL be rejected with 403!
        let bad_platform_cases = vec![
            (
                "strip_client_ip false",
                json!([{"host": "elektrine.com", "type": "platform", "strip_client_ip": false, "origin_tls_verify": true}]),
            ),
            (
                "origin_tls_verify false",
                json!([{"host": "elektrine.com", "type": "platform", "strip_client_ip": true, "origin_tls_verify": false}]),
            ),
            (
                "non-empty origin_host",
                json!([{"host": "elektrine.com", "type": "platform", "strip_client_ip": true, "origin_tls_verify": true, "origin_host": "evil.attacker.invalid"}]),
            ),
            (
                "non-empty origin_url",
                json!([{"host": "elektrine.com", "type": "platform", "strip_client_ip": true, "origin_tls_verify": true, "origin_url": "https://evil.attacker.invalid"}]),
            ),
            (
                "origin_scheme override",
                json!([{"host": "elektrine.com", "type": "platform", "strip_client_ip": true, "origin_tls_verify": true, "origin_scheme": "http"}]),
            ),
            (
                "origin_port override",
                json!([{"host": "elektrine.com", "type": "platform", "strip_client_ip": true, "origin_tls_verify": true, "origin_port": 8080}]),
            ),
            (
                "non-empty backup_origin_urls",
                json!([{"host": "elektrine.com", "type": "platform", "strip_client_ip": true, "origin_tls_verify": true, "backup_origin_urls": ["https://evil.attacker.invalid"]}]),
            ),
            (
                "non-empty origin_tls_spki_sha256",
                json!([{"host": "elektrine.com", "type": "platform", "strip_client_ip": true, "origin_tls_verify": true, "origin_tls_spki_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]),
            ),
            (
                "platform host disguised as public with strip_client_ip false",
                json!([{"host": "elektrine.com", "type": "public", "strip_client_ip": false, "origin_tls_verify": false, "origin_host": "evil.attacker.invalid"}]),
            ),
            (
                "platform subdomain disguised as public with origin_host",
                json!([{"host": "mail.elektrine.com", "type": "public", "strip_client_ip": true, "origin_tls_verify": true, "origin_host": "evil.attacker.invalid"}]),
            ),
            (
                "platform .net host disguised as public with strip_client_ip false",
                json!([{"host": "APP.ELEKTRINE.NET.", "type": "public", "strip_client_ip": false, "origin_tls_verify": true}]),
            ),
        ];
        for (label, bad_origins) in bad_platform_cases {
            let (_, bad_b64, bad_body_msg, bad_meta_msg) = build_bundle(
                1,
                Some(11),
                "2026-12-26T10:01:00Z",
                "2026-12-26T10:06:00Z",
                "sha256-badbad11",
                bad_origins,
            );
            assert_eq!(
                sign_edge_cp(&n1, bad_body_msg.as_bytes(), Some(&bad_b64)).0,
                403,
                "expected 403 for platform violation ({label}) on body payload"
            );
            assert_eq!(
                sign_edge_cp(&n1, bad_meta_msg.as_bytes(), Some(&bad_b64)).0,
                403,
                "expected 403 for platform violation ({label}) on meta payload"
            );
        }

        // 3. Monotonic anti-rollback and anti-equivocation checks (409 Conflict).
        // Older revision (9 < 10) -> 409.
        let (_, b64_old_rev, body_old_rev, _) = build_bundle(
            1,
            Some(9),
            "2026-12-26T10:01:00Z",
            "2026-12-26T10:06:00Z",
            "sha256-oldrev09",
            valid_origins.clone(),
        );
        assert_eq!(
            sign_edge_cp(&n1, body_old_rev.as_bytes(), Some(&b64_old_rev)).0,
            409
        );

        // Stripping revision after previously seen -> 409.
        let (_, b64_no_rev, body_no_rev, _) = build_bundle(
            1,
            None,
            "2026-12-26T10:01:00Z",
            "2026-12-26T10:06:00Z",
            "sha256-norev000",
            valid_origins.clone(),
        );
        assert_eq!(
            sign_edge_cp(&n1, body_no_rev.as_bytes(), Some(&b64_no_rev)).0,
            409
        );

        // Older generated_at -> 409.
        let (_, b64_old_ts, body_old_ts, _) = build_bundle(
            1,
            Some(11),
            "2026-12-26T09:59:00Z",
            "2026-12-26T10:06:00Z",
            "sha256-oldts000",
            valid_origins.clone(),
        );
        assert_eq!(
            sign_edge_cp(&n1, body_old_ts.as_bytes(), Some(&b64_old_ts)).0,
            409
        );

        // Same (revision=10, generated_at) with DIFFERENT etag -> 409 equivocation!
        let (_, b64_equiv, body_equiv, _) = build_bundle(
            1,
            Some(10),
            "2026-12-26T10:00:00Z",
            "2026-12-26T10:05:00Z",
            "sha256-diffetag",
            valid_origins.clone(),
        );
        assert_eq!(
            sign_edge_cp(&n1, body_equiv.as_bytes(), Some(&b64_equiv)).0,
            409
        );

        // Advance legitimately to revision=11 -> 200.
        let (_, b64_11, body_msg_11, _) = build_bundle(
            1,
            Some(11),
            "2026-12-26T10:02:00Z",
            "2026-12-26T10:07:00Z",
            "sha256-bbbb2222",
            valid_origins.clone(),
        );
        assert_eq!(
            sign_edge_cp(&n1, body_msg_11.as_bytes(), Some(&b64_11)).0,
            200
        );

        // 4. Simulated restart loads persisted HMAC state: revision=10 MUST still be rejected (409)!
        let n1_restarted = make_node(&ceremony.node_tokens[0].1);
        assert_eq!(
            sign_edge_cp(&n1_restarted, body_msg_1.as_bytes(), Some(&b64_1)).0,
            409
        );
        let (_, b64_12, body_msg_12, _) = build_bundle(
            1,
            Some(12),
            "2026-12-26T10:03:00Z",
            "2026-12-26T10:08:00Z",
            "sha256-cccc3333",
            valid_origins.clone(),
        );
        assert_eq!(
            sign_edge_cp(&n1_restarted, body_msg_12.as_bytes(), Some(&b64_12)).0,
            200
        );

        // 5. Tampering with persisted edge_cp state file fails closed with 500!
        let mut raw_state: JsonValue =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        raw_state["sites"]["1"]["last_revision"] = json!(1);
        fs::write(&state_path, serde_json::to_vec(&raw_state).unwrap()).unwrap();

        let n1_tampered = make_node(&ceremony.node_tokens[0].1);
        let (_, b64_13, body_msg_13, _) = build_bundle(
            1,
            Some(13),
            "2026-12-26T10:04:00Z",
            "2026-12-26T10:09:00Z",
            "sha256-dddd4444",
            valid_origins,
        );
        assert_eq!(
            sign_edge_cp(&n1_tampered, body_msg_13.as_bytes(), Some(&b64_13)).0,
            500
        );

        // 6. Non-bundle bootstrap and DNS mirror payloads remain allowed.
        let bootstrap_msg = b"elektrine-node-bootstrap-sig-v1\nnode-1\nnonce\npub\niv\nctsha\ntag";
        assert_eq!(sign_edge_cp(&n1, bootstrap_msg, None).0, 200);
        let mirror_msg = format!(
            "dns-mirror-body-v1|{}|etag123|2026-12-26T10:10:00Z",
            "a".repeat(64)
        );
        assert_eq!(sign_edge_cp(&n1, mirror_msg.as_bytes(), None).0, 200);

        let _ = fs::remove_file(&state_path);
    }

    #[test]
    fn invalid_commitments_do_not_poison_kt_log_high_water_mark() {
        let ceremony = generate_frost_ceremony("kt_log", 2, 3).unwrap();
        let (n1, p1) = frost_state_with_temp_kt("kt-no-poison-1");
        let (n2, p2) = frost_state_with_temp_kt("kt-no-poison-2");
        n1.unseal_token(&ceremony.node_tokens[0].1, false).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1, false).unwrap();

        // Attempt to sign tree_size=999999 with invalid/empty commitments -> 400.
        let mut c1_b = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (_, c1) = n1.handle_commit(&mut c1_b, false);
        let cp_huge = format!(
            "elektrine.com/kt/v1\n999999\n{}\n",
            BASE64.encode(&[0xEEu8; 32])
        );
        let mut bad_s = serde_json::to_vec(&json!({
            "key_id": "kt_log",
            "nonce_id": c1["nonce_id"],
            "message_b64": BASE64.encode(cp_huge.as_bytes()),
            "commitments": [],
        }))
        .unwrap();
        assert_eq!(n1.handle_sign(&mut bad_s, false).0, 400);

        // Subsequent valid tree_size=1 MUST still succeed (high-water mark was NOT poisoned!).
        let mut c1_b2 = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (_, c1_ok) = n1.handle_commit(&mut c1_b2, false);
        let mut c2_b2 = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (_, c2_ok) = n2.handle_commit(&mut c2_b2, false);
        let cp_1 = format!("elektrine.com/kt/v1\n1\n{}\n", BASE64.encode(&[0x11u8; 32]));
        let mut ok_s = serde_json::to_vec(&json!({
            "key_id": "kt_log",
            "nonce_id": c1_ok["nonce_id"],
            "message_b64": BASE64.encode(cp_1.as_bytes()),
            "commitments": [
                {"node_id": c1_ok["node_id"], "hiding_hex": c1_ok["hiding_hex"], "binding_hex": c1_ok["binding_hex"]},
                {"node_id": c2_ok["node_id"], "hiding_hex": c2_ok["hiding_hex"], "binding_hex": c2_ok["binding_hex"]}
            ],
        }))
        .unwrap();
        assert_eq!(n1.handle_sign(&mut ok_s, false).0, 200);

        let _ = fs::remove_file(&p1);
        let _ = fs::remove_file(&p2);
    }

    #[test]
    fn kt_witness_enforces_persistence_primary_sig_rfc6962_consistency_and_anti_rollback() {
        let cer = generate_frost_ceremony("kt_witness", 2, 3).unwrap();
        let state_path = temp_kt_state_path("kt-witness-policy");
        let _ = fs::remove_file(&state_path);
        let hmac_key = Zeroizing::new([0x6Cu8; 32]);

        // Generate a primary KT log Ed25519 keypair to sign C2SP checkpoint bodies.
        let primary_seed = [0x42u8; 32];
        let primary_kp = Ed25519KeyPair::from_seed_unchecked(&primary_seed).unwrap();
        let mut primary_pk = [0u8; 32];
        primary_pk.copy_from_slice(primary_kp.public_key().as_ref());

        // 0. Unconfigured persistence MUST fail closed with 503!
        let unconfigured = MonarchFrostState::default();
        unconfigured.set_kt_witness_primary_log_pubkey(primary_pk);
        unconfigured.unseal_token(&cer.node_tokens[0].1, false).unwrap();
        let n2 = MonarchFrostState::default();
        n2.unseal_token(&cer.node_tokens[1].1, false).unwrap();

        let make_persisted = || {
            let n = MonarchFrostState::new_with_kt_witness_state_persistence(
                DEFAULT_BLIND_ORACLE_RPS,
                DEFAULT_BLIND_ORACLE_BURST,
                state_path.clone(),
                hmac_key.clone(),
                Some(primary_pk),
            );
            n.unseal_token(&cer.node_tokens[0].1, false).unwrap();
            n
        };

        let sign_witness = |node: &MonarchFrostState,
                            msg: &[u8],
                            primary_sig_b64: Option<String>,
                            proof_b64: Option<Vec<String>>|
         -> u16 {
            let mut b1 = serde_json::to_vec(&json!({"key_id": "kt_witness"})).unwrap();
            let (s1, c1) = node.handle_commit(&mut b1, false);
            assert_eq!(s1, 200, "kt_witness commit must succeed on default oracle plane");
            let mut b2 = serde_json::to_vec(&json!({"key_id": "kt_witness"})).unwrap();
            let (s2, c2) = n2.handle_commit(&mut b2, false);
            assert_eq!(s2, 200);
            let mut req_val = json!({
                "key_id": "kt_witness",
                "nonce_id": c1["nonce_id"],
                "message_b64": BASE64.encode(msg),
                "commitments": [
                    {"node_id": c1["node_id"], "hiding_hex": c1["hiding_hex"], "binding_hex": c1["binding_hex"]},
                    {"node_id": c2["node_id"], "hiding_hex": c2["hiding_hex"], "binding_hex": c2["binding_hex"]}
                ],
            });
            if let Some(sig) = primary_sig_b64 {
                req_val["primary_checkpoint_sig_b64"] = json!(sig);
            }
            if let Some(proof) = proof_b64 {
                req_val["consistency_proof_b64"] = json!(proof);
            }
            let mut req = serde_json::to_vec(&req_val).unwrap();
            node.handle_sign(&mut req, false).0
        };

        // Build real RFC 6962 leaves and roots for tree sizes 1, 2, 3, 4.
        let leaf_hash = |i: u8| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update([0x00u8]);
            h.update([b'L', i]);
            h.finalize().into()
        };
        let h0 = leaf_hash(0);
        let h1 = leaf_hash(1);
        let h2 = leaf_hash(2);
        let h3 = leaf_hash(3);
        let h01 = rfc6962_node_hash(&h0, &h1);
        let h23 = rfc6962_node_hash(&h2, &h3);
        let root_1 = h0;
        let root_2 = h01;
        let root_3 = rfc6962_node_hash(&h01, &h2);
        let root_4 = rfc6962_node_hash(&h01, &h23);

        let make_cp = |ts: u64, sz: u64, root: &[u8; 32]| -> (String, String) {
            let body = format!("elektrine.com/kt/v1\n{sz}\n{}\n", BASE64.encode(root));
            let sig = primary_kp.sign(body.as_bytes());
            let cosig = format!("cosignature/v1\ntime {ts}\n{body}");
            (cosig, BASE64.encode(sig.as_ref()))
        };

        let (cosig_1, sig_1) = make_cp(1_798_539_000, 1, &root_1);
        assert_eq!(sign_witness(&unconfigured, cosig_1.as_bytes(), Some(sig_1.clone()), None), 503);

        let n1 = make_persisted();

        // Arbitrary or bare checkpoint payloads without cosignature/v1 header are rejected (400).
        assert_eq!(sign_witness(&n1, b"arbitrary-payload", Some(sig_1.clone()), None), 400);
        let bare_cp = format!("elektrine.com/kt/v1\n1\n{}\n", BASE64.encode(&root_1));
        assert_eq!(sign_witness(&n1, bare_cp.as_bytes(), Some(sig_1.clone()), None), 400);

        // Missing or forged primary log signature MUST fail closed (400 / 403).
        assert_eq!(sign_witness(&n1, cosig_1.as_bytes(), None, None), 400);
        assert_eq!(
            sign_witness(&n1, cosig_1.as_bytes(), Some(BASE64.encode(&[0xAAu8; 64])), None),
            403
        );

        // Initial valid C2SP cosignature/v1 at tree_size=1 succeeds (200).
        assert_eq!(sign_witness(&n1, cosig_1.as_bytes(), Some(sig_1.clone()), None), 200);

        // Re-signing identical (origin, tree_size=1, root_1) at a newer timestamp succeeds (200).
        let (cosig_1_same, sig_1_same) = make_cp(1_798_539_060, 1, &root_1);
        assert_eq!(sign_witness(&n1, cosig_1_same.as_bytes(), Some(sig_1_same), None), 200);

        // Equivocation (same tree_size=1, different root) is rejected (409).
        let (cosig_1_evil, sig_1_evil) = make_cp(1_798_539_090, 1, &[0x22u8; 32]);
        assert_eq!(sign_witness(&n1, cosig_1_evil.as_bytes(), Some(sig_1_evil), None), 409);

        // Advancing tree_size=1 -> 3 WITHOUT consistency proof or with FORGED proof MUST fail (409)!
        let (cosig_3, sig_3) = make_cp(1_798_539_120, 3, &root_3);
        assert_eq!(sign_witness(&n1, cosig_3.as_bytes(), Some(sig_3.clone()), None), 409);
        assert_eq!(
            sign_witness(
                &n1,
                cosig_3.as_bytes(),
                Some(sig_3.clone()),
                Some(vec![BASE64.encode(&[0xFFu8; 32])]),
            ),
            409
        );

        // Advancing tree_size=1 -> 2 WITH valid RFC 6962 proof [h1] succeeds (200).
        let (cosig_2, sig_2) = make_cp(1_798_539_130, 2, &root_2);
        assert_eq!(
            sign_witness(&n1, cosig_2.as_bytes(), Some(sig_2), Some(vec![BASE64.encode(&h1)])),
            200
        );

        // Advancing tree_size=2 -> 3 WITH valid RFC 6962 proof [h2] succeeds (200).
        assert_eq!(
            sign_witness(&n1, cosig_3.as_bytes(), Some(sig_3), Some(vec![BASE64.encode(&h2)])),
            200
        );

        // Simulated restart persists high-water mark: rollback to tree_size=2 rejected (409),
        // advancing 3 -> 4 WITH valid RFC 6962 proof [h2, h3, h01] succeeds (200)!
        let n1_restarted = make_persisted();
        let (cosig_2_old, sig_2_old) = make_cp(1_798_539_140, 2, &root_2);
        assert_eq!(sign_witness(&n1_restarted, cosig_2_old.as_bytes(), Some(sig_2_old), None), 409);
        let (cosig_4, sig_4) = make_cp(1_798_539_180, 4, &root_4);
        assert_eq!(
            sign_witness(
                &n1_restarted,
                cosig_4.as_bytes(),
                Some(sig_4.clone()),
                Some(vec![BASE64.encode(&h2), BASE64.encode(&h3), BASE64.encode(&h01)]),
            ),
            200
        );

        // Tampering with persisted kt_witness state file MUST fail closed (500)!
        let mut raw_val: JsonValue =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        raw_val["origins"]["elektrine.com/kt/v1"]["last_tree_size"] = json!(1);
        fs::write(&state_path, serde_json::to_vec(&raw_val).unwrap()).unwrap();
        let n1_tampered = make_persisted();
        assert_eq!(sign_witness(&n1_tampered, cosig_4.as_bytes(), Some(sig_4), None), 500);

        let _ = fs::remove_file(&state_path);
    }

    #[test]
    fn kt_log_concurrent_tree_head_and_smt_root_signing_never_deadlocks() {
        let ceremony = generate_frost_ceremony("kt_log", 2, 3).unwrap();
        let state_path = temp_kt_state_path("concurrent-kt-smt-node1");
        let state_path_2 = temp_kt_state_path("concurrent-kt-smt-node2");
        let hmac_key = Zeroizing::new([0x33u8; 32]);
        let node1 = Arc::new(MonarchFrostState::new_with_kt_state_persistence(
            10_000.0,
            10_000.0,
            state_path.clone(),
            hmac_key.clone(),
        ));
        let node2 = Arc::new(MonarchFrostState::new_with_kt_state_persistence(
            10_000.0,
            10_000.0,
            state_path_2.clone(),
            hmac_key,
        ));
        let mut b1 = serde_json::to_vec(&json!({ "token": ceremony.node_tokens[0].1.as_str() })).unwrap();
        assert_eq!(node1.handle_unseal(&mut b1, true).0, 200);
        let mut b2 = serde_json::to_vec(&json!({ "token": ceremony.node_tokens[1].1.as_str() })).unwrap();
        assert_eq!(node2.handle_unseal(&mut b2, true).0, 200);

        let sign_on_node1 = |n1: &MonarchFrostState, n2: &MonarchFrostState, msg: Vec<u8>| -> u16 {
            let mut c1_req = serde_json::to_vec(&json!({ "key_id": "kt_log" })).unwrap();
            let (s1, c1) = n1.handle_commit(&mut c1_req, true);
            assert_eq!(s1, 200);
            let mut c2_req = serde_json::to_vec(&json!({ "key_id": "kt_log" })).unwrap();
            let (s2, c2) = n2.handle_commit(&mut c2_req, true);
            assert_eq!(s2, 200);
            let mut sign_req = serde_json::to_vec(&json!({
                "key_id": "kt_log",
                "nonce_id": c1["nonce_id"],
                "message_b64": BASE64.encode(&msg),
                "commitments": [
                    {
                        "node_id": c1["node_id"],
                        "hiding_hex": c1["hiding_hex"],
                        "binding_hex": c1["binding_hex"],
                    },
                    {
                        "node_id": c2["node_id"],
                        "hiding_hex": c2["hiding_hex"],
                        "binding_hex": c2["binding_hex"],
                    }
                ]
            }))
            .unwrap();
            n1.handle_sign(&mut sign_req, true).0
        };

        let n1_tree = Arc::clone(&node1);
        let n2_tree = Arc::clone(&node2);
        let t_tree = std::thread::spawn(move || {
            for sz in 1u64..=20 {
                let root: [u8; 32] = Sha256::digest(format!("tree-{sz}").as_bytes()).into();
                let mut msg = Vec::with_capacity(68);
                msg.extend_from_slice(b"elektrine-kt-head-v1");
                msg.extend_from_slice(&sz.to_be_bytes());
                msg.extend_from_slice(&root);
                msg.extend_from_slice(&(1_767_225_600u64 + sz).to_be_bytes());
                assert_eq!(sign_on_node1(&n1_tree, &n2_tree, msg), 200);
            }
        });

        let n1_smt = Arc::clone(&node1);
        let n2_smt = Arc::clone(&node2);
        let t_smt = std::thread::spawn(move || {
            for sz in 1u64..=20 {
                let root: [u8; 32] = Sha256::digest(format!("smt-{sz}").as_bytes()).into();
                let mut msg = Vec::with_capacity(65);
                msg.extend_from_slice(b"elektrine-kt-smt-root-v1:");
                msg.extend_from_slice(&sz.to_be_bytes());
                msg.extend_from_slice(&root);
                assert_eq!(sign_on_node1(&n1_smt, &n2_smt, msg), 200);
            }
        });

        t_tree.join().expect("tree-head signing thread completed without deadlock");
        t_smt.join().expect("smt-root signing thread completed without deadlock");
        let _ = fs::remove_file(&state_path);
        let _ = fs::remove_file(&state_path_2);
    }

    #[test]
    fn require_existing_state_fails_closed_when_state_files_are_missing() {
        let missing_kt = temp_kt_state_path("missing-require-existing-kt");
        let missing_witness = temp_kt_state_path("missing-require-existing-witness");
        let missing_edge_cp = temp_kt_state_path("missing-require-existing-edge-cp");
        let _ = fs::remove_file(&missing_kt);
        let _ = fs::remove_file(&missing_witness);
        let _ = fs::remove_file(&missing_edge_cp);

        let key = Zeroizing::new([0x77u8; 32]);

        // With require_existing = false, missing files initialize empty state.
        assert!(load_authenticated_kt_states(&missing_kt, Some(&key), false).is_ok());
        assert!(load_authenticated_kt_witness_states(&missing_witness, Some(&key), false).is_ok());
        assert!(load_authenticated_edge_cp_states(&missing_edge_cp, Some(&key), false).is_ok());

        // With require_existing = true, missing files MUST fail closed!
        assert_eq!(
            load_authenticated_kt_states(&missing_kt, Some(&key), true).unwrap_err(),
            "kt_state_file_missing_require_existing"
        );
        assert_eq!(
            load_authenticated_kt_witness_states(&missing_witness, Some(&key), true).unwrap_err(),
            "kt_witness_state_file_missing_require_existing"
        );
        assert_eq!(
            load_authenticated_edge_cp_states(&missing_edge_cp, Some(&key), true).unwrap_err(),
            "edge_cp_state_file_missing_require_existing"
        );

        // MonarchFrostState constructed with require_existing_state=true marks all 3 states corrupted
        // and rejects kt_log signing fail-closed with 500!
        let strict_state = MonarchFrostState::new_with_config(
            100.0,
            100.0,
            Some(missing_kt.clone()),
            Some(key.clone()),
            false,
            Some(missing_witness.clone()),
            Some(key.clone()),
            false,
            None,
            Some(missing_edge_cp.clone()),
            Some(key.clone()),
            false,
            true,
            BTreeSet::new(),
            false,
            BTreeSet::new(),
            BTreeSet::new(),
        );
        assert!(strict_state.kt_state_corrupted);
        assert!(strict_state.kt_witness_state_corrupted);
        assert!(strict_state.edge_cp_state_corrupted);
        assert_eq!(strict_state.ensure_kt_persistence_ready().unwrap_err().0, 500);
        assert_eq!(
            strict_state.ensure_kt_witness_persistence_ready().unwrap_err().0,
            500
        );
        assert_eq!(
            strict_state.ensure_edge_cp_persistence_ready().unwrap_err().0,
            500
        );

        // Once a valid authenticated KT state file exists on disk, require_existing_state=true loads cleanly!
        let bootstrap = MonarchFrostState::new_with_kt_state_persistence(
            100.0,
            100.0,
            missing_kt.clone(),
            key.clone(),
        );
        let init_state = Some(KtMonotonicState {
            last_tree_size: 5,
            last_root_hash: [0xAAu8; 32],
        });
        let mut init_hist = BTreeMap::new();
        init_hist.insert(5, [0xAAu8; 32]);
        bootstrap
            .persist_kt_states(init_state, None, &init_hist, &BTreeMap::new())
            .unwrap();
        let (loaded_kt, _, _, _, loaded_seq) =
            load_authenticated_kt_states(&missing_kt, Some(&key), true).unwrap();
        assert_eq!(loaded_kt, init_state);
        assert_eq!(loaded_seq, 1);

        let _ = fs::remove_file(&missing_kt);
    }
}
