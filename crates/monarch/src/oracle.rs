use std::collections::HashSet;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::*;
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub fn monarch_sev_snp_report_data(r255_pubkey_hex: &str) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(b"elektrine-monarch-oracle-v1:");
    hasher.update(r255_pubkey_hex.trim().to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

#[cfg(target_os = "linux")]
fn capture_sev_snp_report(report_data: &[u8; 64]) -> Option<String> {
    use data_encoding::BASE64;
    use std::os::unix::io::AsRawFd;

    #[repr(C)]
    struct SnpReportReq {
        user_data: [u8; 64],
        vmpl: u32,
        rsvd: [u8; 28],
    }

    #[repr(C)]
    struct SnpReportResp {
        data: [u8; 4000],
    }

    #[repr(C)]
    struct SnpGuestRequestIoctl {
        msg_version: u8,
        req_data: u64,
        resp_data: u64,
        exitinfo2: u64,
    }

    const SNP_GET_REPORT: libc::c_ulong = 0xC020_5300;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/sev-guest")
        .ok()?;

    let mut req = SnpReportReq {
        user_data: *report_data,
        vmpl: 0,
        rsvd: [0u8; 28],
    };
    let mut resp = SnpReportResp { data: [0u8; 4000] };
    let mut ioctl_arg = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&mut req as *mut SnpReportReq) as u64,
        resp_data: (&mut resp as *mut SnpReportResp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: `ioctl_arg` points to stack-allocated POD structs sized per Linux `sev-guest` UAPI.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), SNP_GET_REPORT as _, &mut ioctl_arg) };
    if rc != 0 {
        return None;
    }

    let status = u32::from_le_bytes(resp.data[0..4].try_into().ok()?);
    let size = u32::from_le_bytes(resp.data[4..8].try_into().ok()?) as usize;
    if status != 0 || !(1184..=3968).contains(&size) {
        return None;
    }
    Some(BASE64.encode(&resp.data[32..32 + 1184]))
}

#[cfg(not(target_os = "linux"))]
fn capture_sev_snp_report(_report_data: &[u8; 64]) -> Option<String> {
    None
}

fn capture_monarch_sev_snp_report_for_key(
    r255_key: Option<&Arc<RistrettoOracleNodeKey>>,
) -> Option<String> {
    let rk = r255_key?;
    let pubkey_hex = HEXLOWER.encode(rk.public_key_bytes());
    let report_data = monarch_sev_snp_report_data(&pubkey_hex);
    capture_sev_snp_report(&report_data)
}

#[derive(Debug)]
pub enum MonarchError {
    Io(io::Error),
    Crypto(CoreError),
}

impl std::fmt::Display for MonarchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
        }
    }
}

impl std::error::Error for MonarchError {}

impl From<io::Error> for MonarchError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<CoreError> for MonarchError {
    fn from(err: CoreError) -> Self {
        Self::Crypto(err)
    }
}

pub const DEFAULT_BLIND_ORACLE_RPS: f64 = 50.0;

pub const DEFAULT_BLIND_ORACLE_BURST: f64 = 100.0;

pub const MAX_BLIND_EVAL_BATCH_SIZE: usize = 16;

pub const MAX_BLIND_R255_EVAL_BATCH_SIZE: usize = 64;

pub(crate) struct BlindTokenBucket {
    pub(crate) rps: f64,
    pub(crate) burst: f64,
    pub(crate) inner: std::sync::Mutex<(f64, Instant)>,
}

impl BlindTokenBucket {
    pub(crate) fn new(rps: f64, burst: f64) -> Self {
        let safe_rps = if rps.is_finite() && rps > 0.0 {
            rps
        } else {
            DEFAULT_BLIND_ORACLE_RPS
        };
        let safe_burst = if burst.is_finite() && burst >= 1.0 {
            burst
        } else {
            (safe_rps * 2.0).max(1.0)
        };
        Self {
            rps: safe_rps,
            burst: safe_burst,
            inner: std::sync::Mutex::new((safe_burst, Instant::now())),
        }
    }

    pub(crate) fn try_acquire(&self, tokens_needed: usize) -> bool {
        let cost = tokens_needed as f64;
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        let elapsed = now.duration_since(guard.1).as_secs_f64();
        guard.0 = (guard.0 + elapsed * self.rps).min(self.burst);
        guard.1 = now;
        if guard.0 >= cost {
            guard.0 -= cost;
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub struct MonarchBlindOracleConfig {
    pub oracle_key: Option<Arc<MonarchOracleNodeKey>>,
    pub r255_key: Option<Arc<RistrettoOracleNodeKey>>,
    pub alias_siv_key: Option<Arc<Zeroizing<[u8; 64]>>>,
    pub blind_rps: f64,
    pub blind_burst: f64,
    pub oracle_only: bool,
    pub ephemeral_r255_locked: bool,
}

impl Default for MonarchBlindOracleConfig {
    fn default() -> Self {
        Self {
            oracle_key: None,
            r255_key: None,
            alias_siv_key: None,
            blind_rps: DEFAULT_BLIND_ORACLE_RPS,
            blind_burst: DEFAULT_BLIND_ORACLE_BURST,
            oracle_only: false,
            ephemeral_r255_locked: false,
        }
    }
}

pub(crate) fn read_ram_secret_file(
    path: &str,
    required: bool,
    unlink_after_read: bool,
) -> Result<Option<Zeroizing<String>>, MonarchError> {
    let trimmed_path = path.trim();
    if trimmed_path.is_empty() {
        return Ok(None);
    }

    let mut raw = match fs::read(trimmed_path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e)
            if !required
                && matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
        {
            return Ok(None);
        }
        Err(e) => {
            return Err(MonarchError::Io(io::Error::new(
                e.kind(),
                format!("failed to read RAM secret file '{trimmed_path}': {e}"),
            )));
        }
    };

    if unlink_after_read {
        let zero_pad = vec![0u8; raw.len()];
        let _ = fs::write(trimmed_path, &zero_pad);
        let _ = fs::remove_file(trimmed_path);
    }

    let text_res = std::str::from_utf8(&raw).map(|s| s.trim().to_string());
    zeroize_with_fence(&mut *raw);

    match text_res {
        Ok(s) if s.is_empty() => Ok(None),
        Ok(s) => Ok(Some(Zeroizing::new(s))),
        Err(_) => Err(MonarchError::Io(io::Error::other(format!(
            "RAM secret file '{trimmed_path}' is not valid UTF-8"
        )))),
    }
}

pub struct ParsedMonarchKeys {
    pub oracle_key: Option<Arc<MonarchOracleNodeKey>>,
    pub r255_key: Option<Arc<RistrettoOracleNodeKey>>,
    pub alias_siv_key: Option<Arc<Zeroizing<[u8; 64]>>>,
}

pub struct MonarchCeremonyOutput {
    pub nodes: u16,
    pub threshold: u16,
    pub half_a_secret_hex: Zeroizing<String>,
    pub oracle_api_key_hex: Zeroizing<String>,
    pub alias_siv_key_hex: Zeroizing<String>,
    pub v1_pubkeys: Vec<(u16, String)>,
    pub r255_pubkeys: Vec<(u16, String)>,
    pub node_tokens: Vec<(u16, Zeroizing<String>)>,
}

/// Generates a Monarch MODP-4096 / hybrid ceremony (`mk1s` or `mk1t` tokens).
///
/// Security note (MED-11): while the VOPRF secret scalar is threshold-split
/// across nodes (`threshold`-of-`nodes`), `alias_siv_key` (AES-256-SIV for
/// stateless burner aliases) is **replicated per node (1-of-N)** so any single
/// oracle can encode/decode burner addresses without multi-party AES-SIV.
/// Treat compromise of any single unlocked Monarch node as compromising
/// `alias_siv_key` and rotate via dual-slot rolling rotation (`monarch unseal --rotate`).
pub fn generate_monarch_ceremony(
    nodes: u16,
    threshold: u16,
) -> Result<MonarchCeremonyOutput, MonarchError> {
    if nodes == 0 || threshold == 0 || threshold > nodes || nodes > 16 {
        return Err(MonarchError::Io(io::Error::other(
            "invalid ceremony parameters: require 1 <= threshold <= nodes <= 16",
        )));
    }

    let mut half_a = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *half_a).map_err(|e| MonarchError::Io(io::Error::other(e.to_string())))?;
    let mut api_key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *api_key)
        .map_err(|e| MonarchError::Io(io::Error::other(e.to_string())))?;
    let mut siv_key = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut *siv_key)
        .map_err(|e| MonarchError::Io(io::Error::other(e.to_string())))?;

    let half_a_secret_hex = Zeroizing::new(HEXLOWER.encode(&*half_a));
    let oracle_api_key_hex = Zeroizing::new(HEXLOWER.encode(&*api_key));
    let alias_siv_key_hex = Zeroizing::new(HEXLOWER.encode(&*siv_key));

    let mut node_tokens = Vec::with_capacity(nodes as usize);
    let mut v1_pubkeys = Vec::with_capacity(nodes as usize);
    let mut r255_pubkeys = Vec::with_capacity(nodes as usize);
    if threshold == nodes {
        for nid in 1..=nodes {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed)
                .map_err(|e| MonarchError::Io(io::Error::other(e.to_string())))?;
            let mut seed_hex = Zeroizing::new(HEXLOWER.encode(&*seed));
            let vk = MonarchOracleNodeKey::from_secret_seed(seed_hex.as_bytes(), nid);
            v1_pubkeys.push((nid, HEXLOWER.encode(vk.public_key_be())));
            let rk = RistrettoOracleNodeKey::from_secret_seed(seed_hex.as_bytes(), nid);
            r255_pubkeys.push((nid, HEXLOWER.encode(rk.public_key_bytes())));
            let tok = Zeroizing::new(format!("mk1s:{nid}:{}:{}", *seed_hex, *alias_siv_key_hex));
            zeroize_with_fence(&mut *seed_hex);
            zeroize_with_fence(&mut *seed);
            node_tokens.push((nid, tok));
        }
    } else {
        let mut master_k = sample_nonzero_scalar_mod_q().map_err(MonarchError::Crypto)?;
        let ids: Vec<u16> = (1..=nodes).collect();
        let shares = elektrine_core::shamir_split_scalar_mod_q(&master_k, threshold as usize, &ids)
            .map_err(|e| {
                zeroize_with_fence(&mut *master_k);
                MonarchError::Crypto(e)
            })?;
        zeroize_with_fence(&mut *master_k);

        for (nid, share_bytes) in shares {
            let vk = MonarchOracleNodeKey::from_raw_scalar_be(&share_bytes, nid)
                .map_err(MonarchError::Crypto)?;
            v1_pubkeys.push((nid, HEXLOWER.encode(vk.public_key_be())));
            let mut combined = Zeroizing::new([0u8; VOPRF_ELEMENT_LEN + 64]);
            combined[..VOPRF_ELEMENT_LEN].copy_from_slice(&*share_bytes);
            combined[VOPRF_ELEMENT_LEN..].copy_from_slice(&*siv_key);
            let mut b64 = Zeroizing::new(BASE64URL_NOPAD.encode(&*combined));
            zeroize_with_fence(&mut *combined);
            let tok = Zeroizing::new(format!("mk1t:{nid}:{}", *b64));
            zeroize_with_fence(&mut *b64);
            node_tokens.push((nid, tok));
        }
    }

    zeroize_with_fence(&mut *half_a);
    zeroize_with_fence(&mut *api_key);
    zeroize_with_fence(&mut *siv_key);

    Ok(MonarchCeremonyOutput {
        nodes,
        threshold,
        half_a_secret_hex,
        oracle_api_key_hex,
        alias_siv_key_hex,
        v1_pubkeys,
        r255_pubkeys,
        node_tokens,
    })
}

pub struct MonarchR255CeremonyOutput {
    pub nodes: u16,
    pub threshold: u16,
    pub half_a_secret_hex: Zeroizing<String>,
    pub oracle_api_key_hex: Zeroizing<String>,
    pub alias_siv_key_hex: Zeroizing<String>,
    pub r255_pubkeys: Vec<(u16, String)>,
    pub node_tokens: Vec<(u16, Zeroizing<String>)>,
}

/// Generates a Monarch v2 Ristretto255 ceremony (`mk2t` tokens).
///
/// Security note (MED-11): the Ristretto255 VOPRF scalar is threshold-split
/// (`threshold`-of-`nodes`), whereas `alias_siv_key` is **replicated per node
/// (1-of-N)** for stateless burner alias encode/decode. Rotate `alias_siv_key`
/// via dual-slot rolling rotation if any single Monarch node is compromised.
pub fn generate_monarch_r255_ceremony(
    nodes: u16,
    threshold: u16,
) -> Result<MonarchR255CeremonyOutput, MonarchError> {
    if nodes == 0 || threshold == 0 || threshold > nodes || nodes > 16 {
        return Err(MonarchError::Io(io::Error::other(
            "invalid ceremony parameters: require 1 <= threshold <= nodes <= 16",
        )));
    }

    let mut half_a = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *half_a).map_err(|e| MonarchError::Io(io::Error::other(e.to_string())))?;
    let mut api_key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *api_key)
        .map_err(|e| MonarchError::Io(io::Error::other(e.to_string())))?;
    let mut siv_key = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut *siv_key)
        .map_err(|e| MonarchError::Io(io::Error::other(e.to_string())))?;

    let half_a_secret_hex = Zeroizing::new(HEXLOWER.encode(&*half_a));
    let oracle_api_key_hex = Zeroizing::new(HEXLOWER.encode(&*api_key));
    let alias_siv_key_hex = Zeroizing::new(HEXLOWER.encode(&*siv_key));

    let mut master_k = sample_nonzero_r255_scalar().map_err(MonarchError::Crypto)?;
    let ids: Vec<u16> = (1..=nodes).collect();
    let shares = if threshold < nodes {
        r255_shamir_split_scalar(&master_k, threshold as usize, &ids).map_err(|e| {
            zeroize_with_fence(&mut *master_k);
            MonarchError::Crypto(e)
        })?
    } else {
        r255_split_additive_scalars(&master_k, &ids).map_err(|e| {
            zeroize_with_fence(&mut *master_k);
            MonarchError::Crypto(e)
        })?
    };
    zeroize_with_fence(&mut *master_k);

    let mut node_tokens = Vec::with_capacity(nodes as usize);
    let mut r255_pubkeys = Vec::with_capacity(nodes as usize);
    for (nid, share_bytes) in shares {
        let rk = RistrettoOracleNodeKey::from_raw_scalar_le(&share_bytes, nid)
            .map_err(MonarchError::Crypto)?;
        r255_pubkeys.push((nid, HEXLOWER.encode(rk.public_key_bytes())));

        let mut combined = Zeroizing::new([0u8; R255_SCALAR_LEN + 64]);
        combined[..R255_SCALAR_LEN].copy_from_slice(&*share_bytes);
        combined[R255_SCALAR_LEN..].copy_from_slice(&*siv_key);
        let mut b64 = Zeroizing::new(BASE64URL_NOPAD.encode(&*combined));
        zeroize_with_fence(&mut *combined);
        let tok = Zeroizing::new(format!("mk2t:{nid}:{}", *b64));
        zeroize_with_fence(&mut *b64);
        node_tokens.push((nid, tok));
    }

    zeroize_with_fence(&mut *half_a);
    zeroize_with_fence(&mut *api_key);
    zeroize_with_fence(&mut *siv_key);

    Ok(MonarchR255CeremonyOutput {
        nodes,
        threshold,
        half_a_secret_hex,
        oracle_api_key_hex,
        alias_siv_key_hex,
        r255_pubkeys,
        node_tokens,
    })
}

pub struct MonarchReshareOutput {
    pub nodes: u16,
    pub threshold: u16,
    pub v1_pubkeys: Vec<(u16, String)>,
    pub r255_pubkeys: Vec<(u16, String)>,
    pub node_tokens: Vec<(u16, Zeroizing<String>)>,
}

pub fn reshare_monarch_tokens(
    existing_tokens: &[&str],
    existing_is_shamir: bool,
    new_threshold: u16,
    new_nodes: u16,
) -> Result<MonarchReshareOutput, MonarchError> {
    if new_nodes == 0 || new_threshold == 0 || new_threshold > new_nodes || new_nodes > 16 {
        return Err(MonarchError::Io(io::Error::other(
            "invalid reshare parameters: require 1 <= new_threshold <= new_nodes <= 16",
        )));
    }
    if existing_tokens.is_empty() {
        return Err(MonarchError::Io(io::Error::other(
            "at least one existing token is required to reshare",
        )));
    }

    let mut modp_keys: Vec<(u16, Zeroizing<[u8; VOPRF_ELEMENT_LEN]>)> = Vec::new();
    let mut r255_keys: Vec<(u16, Zeroizing<[u8; R255_SCALAR_LEN]>)> = Vec::new();
    let mut seen_ids: HashSet<u16> = HashSet::new();
    let mut shared_siv: Option<Arc<Zeroizing<[u8; 64]>>> = None;

    for raw in existing_tokens {
        let parsed = parse_monarch_share_token(raw)?;
        let siv_key = parsed
            .alias_siv_key
            .ok_or_else(|| MonarchError::Io(io::Error::other("token missing alias_siv_key")))?;

        if let Some(ref expected_siv) = shared_siv {
            let eq: bool = expected_siv.as_slice().ct_eq(siv_key.as_slice()).into();
            if !eq {
                return Err(MonarchError::Io(io::Error::other(
                    "existing tokens do not share the same alias_siv_key (mismatched ceremony)",
                )));
            }
        } else {
            shared_siv = Some(siv_key);
        }

        let nid = parsed
            .oracle_key
            .as_ref()
            .map(|k| k.node_id())
            .or_else(|| parsed.r255_key.as_ref().map(|k| k.node_id()))
            .ok_or_else(|| {
                MonarchError::Io(io::Error::other("token missing VOPRF scalar share"))
            })?;

        if !seen_ids.insert(nid) {
            return Err(MonarchError::Io(io::Error::other(
                "duplicate node_id in existing tokens",
            )));
        }

        if let Some(ok) = parsed.oracle_key {
            modp_keys.push((nid, ok.to_scalar_be_zeroizing()));
        }
        if let Some(rk) = parsed.r255_key {
            r255_keys.push((nid, rk.to_scalar_le_zeroizing()));
        }
    }

    let siv_key = shared_siv.ok_or_else(|| {
        MonarchError::Io(io::Error::other("missing alias_siv_key in existing tokens"))
    })?;

    let has_all_modp = modp_keys.len() == existing_tokens.len();
    let has_all_r255 = r255_keys.len() == existing_tokens.len();
    if !has_all_modp && !has_all_r255 {
        return Err(MonarchError::Io(io::Error::other(
            "existing tokens must consistently contain MODP-4096 and/or Ristretto255 shares",
        )));
    }

    let new_ids: Vec<u16> = (1..=new_nodes).collect();

    let new_modp_shares = if has_all_modp {
        let mut master_k = if existing_is_shamir {
            let mut tuples: Vec<(u16, [u8; VOPRF_ELEMENT_LEN])> =
                modp_keys.iter().map(|(nid, s)| (*nid, **s)).collect();
            let res = elektrine_core::shamir_reconstruct_scalar_mod_q(&tuples);
            for (_, s) in &mut tuples {
                zeroize_with_fence(s);
            }
            res.map_err(MonarchError::Crypto)?
        } else {
            let mut scalars: Vec<[u8; VOPRF_ELEMENT_LEN]> =
                modp_keys.iter().map(|(_, s)| **s).collect();
            let res = elektrine_core::combine_additive_scalars_mod_q(&scalars);
            for s in &mut scalars {
                zeroize_with_fence(s);
            }
            res.map_err(MonarchError::Crypto)?
        };
        let shares = if new_threshold < new_nodes {
            elektrine_core::shamir_split_scalar_mod_q(&master_k, new_threshold as usize, &new_ids)
                .map_err(|e| {
                zeroize_with_fence(&mut *master_k);
                MonarchError::Crypto(e)
            })?
        } else {
            elektrine_core::split_additive_scalars_mod_q(&master_k, &new_ids).map_err(|e| {
                zeroize_with_fence(&mut *master_k);
                MonarchError::Crypto(e)
            })?
        };
        zeroize_with_fence(&mut *master_k);
        Some(shares)
    } else {
        None
    };

    let new_r255_shares = if has_all_r255 {
        let mut master_r255 = if existing_is_shamir {
            let mut tuples: Vec<(u16, [u8; R255_SCALAR_LEN])> =
                r255_keys.iter().map(|(nid, s)| (*nid, **s)).collect();
            let res = r255_shamir_reconstruct_scalar(&tuples);
            for (_, s) in &mut tuples {
                zeroize_with_fence(s);
            }
            res.map_err(MonarchError::Crypto)?
        } else {
            let mut scalars: Vec<[u8; R255_SCALAR_LEN]> =
                r255_keys.iter().map(|(_, s)| **s).collect();
            let res = r255_combine_additive_scalars(&scalars);
            for s in &mut scalars {
                zeroize_with_fence(s);
            }
            res.map_err(MonarchError::Crypto)?
        };
        let shares = if new_threshold < new_nodes {
            r255_shamir_split_scalar(&master_r255, new_threshold as usize, &new_ids).map_err(
                |e| {
                    zeroize_with_fence(&mut *master_r255);
                    MonarchError::Crypto(e)
                },
            )?
        } else {
            r255_split_additive_scalars(&master_r255, &new_ids).map_err(|e| {
                zeroize_with_fence(&mut *master_r255);
                MonarchError::Crypto(e)
            })?
        };
        zeroize_with_fence(&mut *master_r255);
        Some(shares)
    } else {
        None
    };

    let mut node_tokens = Vec::with_capacity(new_nodes as usize);
    let mut v1_pubkeys = Vec::with_capacity(new_nodes as usize);
    let mut r255_pubkeys = Vec::with_capacity(new_nodes as usize);

    match (new_modp_shares, new_r255_shares) {
        (Some(modp_list), Some(r255_list)) => {
            for ((nid, modp_share), (nid2, r255_share)) in modp_list.into_iter().zip(r255_list) {
                debug_assert_eq!(nid, nid2);
                let vk = MonarchOracleNodeKey::from_raw_scalar_be(&modp_share, nid)
                    .map_err(MonarchError::Crypto)?;
                v1_pubkeys.push((nid, HEXLOWER.encode(vk.public_key_be())));
                let rk = RistrettoOracleNodeKey::from_raw_scalar_le(&r255_share, nid)
                    .map_err(MonarchError::Crypto)?;
                r255_pubkeys.push((nid, HEXLOWER.encode(rk.public_key_bytes())));

                let mut combined = Zeroizing::new([0u8; VOPRF_ELEMENT_LEN + R255_SCALAR_LEN + 64]);
                combined[..VOPRF_ELEMENT_LEN].copy_from_slice(&*modp_share);
                combined[VOPRF_ELEMENT_LEN..VOPRF_ELEMENT_LEN + R255_SCALAR_LEN]
                    .copy_from_slice(&*r255_share);
                combined[VOPRF_ELEMENT_LEN + R255_SCALAR_LEN..].copy_from_slice(&**siv_key);
                let mut b64 = Zeroizing::new(BASE64URL_NOPAD.encode(&*combined));
                zeroize_with_fence(&mut *combined);
                let tok = Zeroizing::new(format!("mk2h:{nid}:{}", *b64));
                zeroize_with_fence(&mut *b64);
                node_tokens.push((nid, tok));
            }
        }
        (None, Some(r255_list)) => {
            for (nid, r255_share) in r255_list {
                let rk = RistrettoOracleNodeKey::from_raw_scalar_le(&r255_share, nid)
                    .map_err(MonarchError::Crypto)?;
                r255_pubkeys.push((nid, HEXLOWER.encode(rk.public_key_bytes())));

                let mut combined = Zeroizing::new([0u8; R255_SCALAR_LEN + 64]);
                combined[..R255_SCALAR_LEN].copy_from_slice(&*r255_share);
                combined[R255_SCALAR_LEN..].copy_from_slice(&**siv_key);
                let mut b64 = Zeroizing::new(BASE64URL_NOPAD.encode(&*combined));
                zeroize_with_fence(&mut *combined);
                let tok = Zeroizing::new(format!("mk2t:{nid}:{}", *b64));
                zeroize_with_fence(&mut *b64);
                node_tokens.push((nid, tok));
            }
        }
        (Some(modp_list), None) => {
            for (nid, share_bytes) in modp_list {
                let vk = MonarchOracleNodeKey::from_raw_scalar_be(&share_bytes, nid)
                    .map_err(MonarchError::Crypto)?;
                v1_pubkeys.push((nid, HEXLOWER.encode(vk.public_key_be())));
                let mut combined = Zeroizing::new([0u8; VOPRF_ELEMENT_LEN + 64]);
                combined[..VOPRF_ELEMENT_LEN].copy_from_slice(&*share_bytes);
                combined[VOPRF_ELEMENT_LEN..].copy_from_slice(&**siv_key);
                let mut b64 = Zeroizing::new(BASE64URL_NOPAD.encode(&*combined));
                zeroize_with_fence(&mut *combined);
                let tok = Zeroizing::new(format!("mk1t:{nid}:{}", *b64));
                zeroize_with_fence(&mut *b64);
                node_tokens.push((nid, tok));
            }
        }
        (None, None) => unreachable!(),
    }

    Ok(MonarchReshareOutput {
        nodes: new_nodes,
        threshold: new_threshold,
        v1_pubkeys,
        r255_pubkeys,
        node_tokens,
    })
}

pub(crate) fn reconstruct_r255_master_from_tokens(
    tokens: &[&str],
    is_shamir: bool,
) -> Result<Zeroizing<[u8; R255_SCALAR_LEN]>, MonarchError> {
    if tokens.is_empty() {
        return Err(MonarchError::Io(io::Error::other(
            "at least one token is required",
        )));
    }
    let mut keys: Vec<(u16, Zeroizing<[u8; R255_SCALAR_LEN]>)> = Vec::with_capacity(tokens.len());
    let mut seen_ids: HashSet<u16> = HashSet::new();
    for raw in tokens {
        let parsed = parse_monarch_share_token(raw)?;
        let rk = parsed.r255_key.ok_or_else(|| {
            MonarchError::Io(io::Error::other(
                "token does not contain a Ristretto255 key share (expected mk1s, mk2t, or mk2h)",
            ))
        })?;
        if !seen_ids.insert(rk.node_id()) {
            return Err(MonarchError::Io(io::Error::other(
                "duplicate node_id in token list",
            )));
        }
        keys.push((rk.node_id(), rk.to_scalar_le_zeroizing()));
    }
    if is_shamir {
        let mut tuples: Vec<(u16, [u8; R255_SCALAR_LEN])> =
            keys.iter().map(|(nid, s)| (*nid, **s)).collect();
        let res = r255_shamir_reconstruct_scalar(&tuples);
        for (_, s) in &mut tuples {
            zeroize_with_fence(s);
        }
        res.map_err(MonarchError::Crypto)
    } else {
        let mut scalars: Vec<[u8; R255_SCALAR_LEN]> = keys.iter().map(|(_, s)| **s).collect();
        let res = r255_combine_additive_scalars(&scalars);
        for s in &mut scalars {
            zeroize_with_fence(s);
        }
        res.map_err(MonarchError::Crypto)
    }
}

pub fn compute_monarch_r255_rekey_delta(
    old_tokens: &[&str],
    old_is_shamir: bool,
    new_tokens: &[&str],
    new_is_shamir: bool,
) -> Result<Zeroizing<String>, MonarchError> {
    let mut old_k = reconstruct_r255_master_from_tokens(old_tokens, old_is_shamir)?;
    let mut new_k =
        reconstruct_r255_master_from_tokens(new_tokens, new_is_shamir).inspect_err(|_| {
            zeroize_with_fence(&mut *old_k);
        })?;
    let mut delta = r255_compute_rekey_delta(&old_k, &new_k).map_err(|e| {
        zeroize_with_fence(&mut *old_k);
        zeroize_with_fence(&mut *new_k);
        MonarchError::Crypto(e)
    })?;
    zeroize_with_fence(&mut *old_k);
    zeroize_with_fence(&mut *new_k);
    let delta_hex = Zeroizing::new(HEXLOWER.encode(&*delta));
    zeroize_with_fence(&mut *delta);
    Ok(delta_hex)
}

pub fn parse_monarch_share_token(raw_token: &str) -> Result<ParsedMonarchKeys, MonarchError> {
    let trimmed = raw_token.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        ["mk1s", nid_str, seed_hex, siv_hex] => {
            let nid = nid_str
                .parse::<u16>()
                .map_err(|_| MonarchError::Io(io::Error::other("invalid node_id in mk1s token")))?;
            if nid == 0 {
                return Err(MonarchError::Io(io::Error::other(
                    "node_id in mk1s token must be >= 1",
                )));
            }
            parse_monarch_keys_from_inputs(
                nid,
                None,
                Some(Zeroizing::new((*seed_hex).to_string())),
                Some(Zeroizing::new((*siv_hex).to_string())),
            )
        }
        ["mk1t", nid_str, payload_b64] => {
            let nid = nid_str
                .parse::<u16>()
                .map_err(|_| MonarchError::Io(io::Error::other("invalid node_id in mk1t token")))?;
            if nid == 0 {
                return Err(MonarchError::Io(io::Error::other(
                    "node_id in mk1t token must be >= 1",
                )));
            }
            let mut raw = Zeroizing::new(BASE64URL_NOPAD.decode(payload_b64.as_bytes()).map_err(
                |_| MonarchError::Io(io::Error::other("malformed base64url in mk1t token")),
            )?);
            if raw.len() != VOPRF_ELEMENT_LEN + 64 {
                zeroize_with_fence(&mut *raw);
                return Err(MonarchError::Io(io::Error::other(
                    "invalid payload length in mk1t token",
                )));
            }
            let scalar_hex = Zeroizing::new(HEXLOWER.encode(&raw[..VOPRF_ELEMENT_LEN]));
            let siv_hex = Zeroizing::new(HEXLOWER.encode(&raw[VOPRF_ELEMENT_LEN..]));
            zeroize_with_fence(&mut *raw);
            parse_monarch_keys_from_inputs(nid, Some(scalar_hex), None, Some(siv_hex))
        }
        ["mk2t", nid_str, payload_b64] => {
            let nid = nid_str
                .parse::<u16>()
                .map_err(|_| MonarchError::Io(io::Error::other("invalid node_id in mk2t token")))?;
            if nid == 0 {
                return Err(MonarchError::Io(io::Error::other(
                    "node_id in mk2t token must be >= 1",
                )));
            }
            let mut raw = Zeroizing::new(BASE64URL_NOPAD.decode(payload_b64.as_bytes()).map_err(
                |_| MonarchError::Io(io::Error::other("malformed base64url in mk2t token")),
            )?);
            if raw.len() != R255_SCALAR_LEN + 64 {
                zeroize_with_fence(&mut *raw);
                return Err(MonarchError::Io(io::Error::other(
                    "invalid payload length in mk2t token",
                )));
            }
            let mut r255_arr = Zeroizing::new([0u8; R255_SCALAR_LEN]);
            r255_arr.copy_from_slice(&raw[..R255_SCALAR_LEN]);
            let mut siv_arr = Zeroizing::new([0u8; 64]);
            siv_arr.copy_from_slice(&raw[R255_SCALAR_LEN..]);
            zeroize_with_fence(&mut *raw);
            let r255_key =
                RistrettoOracleNodeKey::from_raw_scalar_le(&r255_arr, nid).map_err(|e| {
                    zeroize_with_fence(&mut *r255_arr);
                    zeroize_with_fence(&mut *siv_arr);
                    MonarchError::Crypto(e)
                })?;
            zeroize_with_fence(&mut *r255_arr);
            Ok(ParsedMonarchKeys {
                oracle_key: None,
                r255_key: Some(Arc::new(r255_key)),
                alias_siv_key: Some(Arc::new(siv_arr)),
            })
        }
        ["mk2h", nid_str, payload_b64] => {
            let nid = nid_str
                .parse::<u16>()
                .map_err(|_| MonarchError::Io(io::Error::other("invalid node_id in mk2h token")))?;
            if nid == 0 {
                return Err(MonarchError::Io(io::Error::other(
                    "node_id in mk2h token must be >= 1",
                )));
            }
            let mut raw = Zeroizing::new(BASE64URL_NOPAD.decode(payload_b64.as_bytes()).map_err(
                |_| MonarchError::Io(io::Error::other("malformed base64url in mk2h token")),
            )?);
            if raw.len() != VOPRF_ELEMENT_LEN + R255_SCALAR_LEN + 64 {
                zeroize_with_fence(&mut *raw);
                return Err(MonarchError::Io(io::Error::other(
                    "invalid payload length in mk2h token",
                )));
            }
            let mut modp_arr = Zeroizing::new([0u8; VOPRF_ELEMENT_LEN]);
            modp_arr.copy_from_slice(&raw[..VOPRF_ELEMENT_LEN]);
            let mut r255_arr = Zeroizing::new([0u8; R255_SCALAR_LEN]);
            r255_arr.copy_from_slice(&raw[VOPRF_ELEMENT_LEN..VOPRF_ELEMENT_LEN + R255_SCALAR_LEN]);
            let mut siv_arr = Zeroizing::new([0u8; 64]);
            siv_arr.copy_from_slice(&raw[VOPRF_ELEMENT_LEN + R255_SCALAR_LEN..]);
            zeroize_with_fence(&mut *raw);

            let oracle_key =
                MonarchOracleNodeKey::from_raw_scalar_be(&modp_arr, nid).map_err(|e| {
                    zeroize_with_fence(&mut *modp_arr);
                    zeroize_with_fence(&mut *r255_arr);
                    zeroize_with_fence(&mut *siv_arr);
                    MonarchError::Crypto(e)
                })?;
            zeroize_with_fence(&mut *modp_arr);
            let r255_key =
                RistrettoOracleNodeKey::from_raw_scalar_le(&r255_arr, nid).map_err(|e| {
                    zeroize_with_fence(&mut *r255_arr);
                    zeroize_with_fence(&mut *siv_arr);
                    MonarchError::Crypto(e)
                })?;
            zeroize_with_fence(&mut *r255_arr);
            Ok(ParsedMonarchKeys {
                oracle_key: Some(Arc::new(oracle_key)),
                r255_key: Some(Arc::new(r255_key)),
                alias_siv_key: Some(Arc::new(siv_arr)),
            })
        }
        _ => Err(MonarchError::Io(io::Error::other(
            "unrecognized share token format (expected mk1s:..., mk1t:..., mk2t:..., or mk2h:...)",
        ))),
    }
}

pub(crate) fn parse_monarch_keys_from_inputs(
    node_id: u16,
    mut scalar_hex: Option<Zeroizing<String>>,
    mut blind_half_b: Option<Zeroizing<String>>,
    mut alias_siv_hex: Option<Zeroizing<String>>,
) -> Result<ParsedMonarchKeys, MonarchError> {
    let oracle_key = if let Some(ref mut raw_scalar) = scalar_hex {
        let clean = raw_scalar
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw_scalar.trim().strip_prefix("0X"))
            .unwrap_or(raw_scalar.trim());
        if clean.len() != VOPRF_ELEMENT_HEX_LEN {
            zeroize_with_fence(&mut **raw_scalar);
            if let Some(ref mut hb) = blind_half_b {
                zeroize_with_fence(&mut **hb);
            }
            if let Some(ref mut sh) = alias_siv_hex {
                zeroize_with_fence(&mut **sh);
            }
            return Err(MonarchError::Io(io::Error::other(
                "invalid ELEKTRINE_MONARCH_SCALAR_HEX: expected 1024 hex chars (512 bytes)",
            )));
        }
        let decoded_res = HEXLOWER_PERMISSIVE.decode(clean.as_bytes());
        zeroize_with_fence(&mut **raw_scalar);
        let mut decoded = Zeroizing::new(decoded_res.map_err(|_| {
            if let Some(ref mut hb) = blind_half_b {
                zeroize_with_fence(&mut **hb);
            }
            if let Some(ref mut sh) = alias_siv_hex {
                zeroize_with_fence(&mut **sh);
            }
            MonarchError::Io(io::Error::other(
                "invalid ELEKTRINE_MONARCH_SCALAR_HEX: malformed hex",
            ))
        })?);
        let mut arr = Zeroizing::new([0u8; VOPRF_ELEMENT_LEN]);
        arr.copy_from_slice(&decoded);
        zeroize_with_fence(&mut *decoded);
        let node_key = MonarchOracleNodeKey::from_raw_scalar_be(&arr, node_id).map_err(|e| {
            zeroize_with_fence(&mut *arr);
            if let Some(ref mut hb) = blind_half_b {
                zeroize_with_fence(&mut **hb);
            }
            if let Some(ref mut sh) = alias_siv_hex {
                zeroize_with_fence(&mut **sh);
            }
            MonarchError::Crypto(e)
        })?;
        zeroize_with_fence(&mut *arr);
        Some(Arc::new(node_key))
    } else {
        blind_half_b.as_ref().map(|half_b| {
            Arc::new(MonarchOracleNodeKey::from_secret_seed(
                half_b.as_bytes(),
                node_id,
            ))
        })
    };

    let r255_key = blind_half_b.as_ref().map(|half_b| {
        Arc::new(RistrettoOracleNodeKey::from_secret_seed(
            half_b.as_bytes(),
            node_id,
        ))
    });

    let alias_siv_key = if let Some(ref mut raw_siv) = alias_siv_hex {
        let clean = raw_siv
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw_siv.trim().strip_prefix("0X"))
            .unwrap_or(raw_siv.trim());
        if clean.len() != 128 {
            zeroize_with_fence(&mut **raw_siv);
            if let Some(ref mut hb) = blind_half_b {
                zeroize_with_fence(&mut **hb);
            }
            return Err(MonarchError::Io(io::Error::other(
                "invalid ELEKTRINE_ALIAS_SIV_KEY: expected 128 hex chars (64 bytes)",
            )));
        }
        let decoded_res = HEXLOWER_PERMISSIVE.decode(clean.as_bytes());
        zeroize_with_fence(&mut **raw_siv);
        let mut decoded = Zeroizing::new(decoded_res.map_err(|_| {
            if let Some(ref mut hb) = blind_half_b {
                zeroize_with_fence(&mut **hb);
            }
            MonarchError::Io(io::Error::other(
                "invalid ELEKTRINE_ALIAS_SIV_KEY: malformed hex",
            ))
        })?);
        let mut arr = Zeroizing::new([0u8; 64]);
        arr.copy_from_slice(&decoded);
        zeroize_with_fence(&mut *decoded);
        Some(Arc::new(arr))
    } else {
        blind_half_b
            .as_ref()
            .map(|half_b| Arc::new(derive_monarch_siv_key_from_seed(half_b.as_bytes())))
    };

    if let Some(ref mut hb) = blind_half_b {
        zeroize_with_fence(&mut **hb);
    }

    Ok(ParsedMonarchKeys {
        oracle_key,
        r255_key,
        alias_siv_key,
    })
}

impl MonarchBlindOracleConfig {
    pub fn from_env() -> Result<Self, MonarchError> {
        Self::from_lookup_with_default_tmpfs(
            |k| {
                std::env::var(k)
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            },
            true,
        )
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, MonarchError>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_lookup_with_default_tmpfs(lookup, false)
    }

    pub(crate) fn from_lookup_with_default_tmpfs<F>(
        lookup: F,
        check_default_run_tmpfs: bool,
    ) -> Result<Self, MonarchError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let node_id = match lookup("ELEKTRINE_MONARCH_NODE_ID") {
            Some(raw) => {
                let id = raw.trim().parse::<u16>().map_err(|_| {
                    MonarchError::Io(io::Error::other(
                        "invalid ELEKTRINE_MONARCH_NODE_ID: expected u16 >= 1",
                    ))
                })?;
                if id == 0 {
                    return Err(MonarchError::Io(io::Error::other(
                        "invalid ELEKTRINE_MONARCH_NODE_ID: must be >= 1",
                    )));
                }
                id
            }
            None => 1,
        };

        let unlink_files = lookup("ELEKTRINE_UNLINK_SECRET_FILES")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
            .unwrap_or(false);

        let resolve_secret = |env_key: &str,
                              file_key: &str,
                              default_run_path: &str|
         -> Result<Option<Zeroizing<String>>, MonarchError> {
            if let Some(file_path) = lookup(file_key) {
                return read_ram_secret_file(&file_path, true, unlink_files);
            }
            if let Some(val) = lookup(env_key) {
                return Ok(Some(Zeroizing::new(val)));
            }
            if check_default_run_tmpfs {
                return read_ram_secret_file(default_run_path, false, unlink_files);
            }
            Ok(None)
        };

        let share_token = resolve_secret(
            "ELEKTRINE_MONARCH_SHARE_TOKEN",
            "ELEKTRINE_MONARCH_SHARE_TOKEN_FILE",
            "/run/elektrine/monarch_share_token",
        )?;
        let blind_half_b = resolve_secret(
            "ELEKTRINE_BLIND_HALF_B",
            "ELEKTRINE_BLIND_HALF_B_FILE",
            "/run/elektrine/monarch_half_b",
        )?;
        let scalar_hex = resolve_secret(
            "ELEKTRINE_MONARCH_SCALAR_HEX",
            "ELEKTRINE_MONARCH_SCALAR_HEX_FILE",
            "/run/elektrine/monarch_scalar_hex",
        )?;
        let alias_siv_hex = resolve_secret(
            "ELEKTRINE_ALIAS_SIV_KEY",
            "ELEKTRINE_ALIAS_SIV_KEY_FILE",
            "/run/elektrine/monarch_siv_key",
        )?;

        let parsed = if let Some(mut tok) = share_token {
            let res = parse_monarch_share_token(&tok);
            zeroize_with_fence(&mut *tok);
            res?
        } else {
            parse_monarch_keys_from_inputs(node_id, scalar_hex, blind_half_b, alias_siv_hex)?
        };
        let ephemeral_r255 = lookup("ELEKTRINE_MONARCH_EPHEMERAL_R255")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
            .unwrap_or(false);

        let oracle_key = parsed.oracle_key;
        let r255_key = match parsed.r255_key {
            Some(k) => Some(k),
            None if ephemeral_r255 => {
                let mut seed = [0u8; 32];
                getrandom::fill(&mut seed).map_err(|err| {
                    MonarchError::Io(io::Error::other(format!(
                        "failed to generate ephemeral Ristretto255 seed: {err}"
                    )))
                })?;
                let rk = Arc::new(RistrettoOracleNodeKey::from_secret_seed(&seed, node_id));
                zeroize_with_fence(&mut seed);
                Some(rk)
            }
            None => None,
        };
        let alias_siv_key = parsed.alias_siv_key;

        let blind_rps = match lookup("ELEKTRINE_BLIND_RPS") {
            Some(raw) => {
                let parsed = raw.trim().parse::<f64>().map_err(|_| {
                    MonarchError::Io(io::Error::other(
                        "invalid ELEKTRINE_BLIND_RPS: expected positive number",
                    ))
                })?;
                if !parsed.is_finite() || parsed <= 0.0 {
                    return Err(MonarchError::Io(io::Error::other(
                        "invalid ELEKTRINE_BLIND_RPS: must be > 0",
                    )));
                }
                parsed
            }
            None => DEFAULT_BLIND_ORACLE_RPS,
        };

        let blind_burst = match lookup("ELEKTRINE_BLIND_BURST") {
            Some(raw) => {
                let parsed = raw.trim().parse::<f64>().map_err(|_| {
                    MonarchError::Io(io::Error::other(
                        "invalid ELEKTRINE_BLIND_BURST: expected number >= 1",
                    ))
                })?;
                if !parsed.is_finite() || parsed < 1.0 {
                    return Err(MonarchError::Io(io::Error::other(
                        "invalid ELEKTRINE_BLIND_BURST: must be >= 1",
                    )));
                }
                parsed
            }
            None => (blind_rps * 2.0).max(1.0),
        };

        let oracle_only = lookup("ELEKTRINE_ORACLE_ONLY")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
            .unwrap_or(false);

        Ok(Self {
            oracle_key,
            r255_key,
            alias_siv_key,
            blind_rps,
            blind_burst,
            oracle_only,
            ephemeral_r255_locked: ephemeral_r255,
        })
    }
}

struct MonarchRuntimeKeys {
    oracle_key: Option<Arc<MonarchOracleNodeKey>>,
    r255_key: Option<Arc<RistrettoOracleNodeKey>>,
    siv_key: Option<Arc<Zeroizing<[u8; 64]>>>,
    sev_snp_report: Option<String>,
    previous_oracle_key: Option<Arc<MonarchOracleNodeKey>>,
    previous_r255_key: Option<Arc<RistrettoOracleNodeKey>>,
    previous_siv_key: Option<Arc<Zeroizing<[u8; 64]>>>,
}

pub struct MonarchOracleState {
    keys: RwLock<MonarchRuntimeKeys>,
    rate_limiter: BlindTokenBucket,
    rate_limited_total: AtomicU64,
    ephemeral_r255_locked: bool,
}

impl MonarchOracleState {
    pub fn new(cfg: &MonarchBlindOracleConfig) -> Self {
        let sev_snp_report = capture_monarch_sev_snp_report_for_key(cfg.r255_key.as_ref());
        Self {
            keys: RwLock::new(MonarchRuntimeKeys {
                oracle_key: cfg.oracle_key.clone(),
                r255_key: cfg.r255_key.clone(),
                siv_key: cfg.alias_siv_key.clone(),
                sev_snp_report,
                previous_oracle_key: None,
                previous_r255_key: None,
                previous_siv_key: None,
            }),
            rate_limiter: BlindTokenBucket::new(cfg.blind_rps, cfg.blind_burst),
            rate_limited_total: AtomicU64::new(0),
            ephemeral_r255_locked: cfg.ephemeral_r255_locked,
        }
    }

    pub fn rate_limited_count(&self) -> u64 {
        self.rate_limited_total.load(Ordering::Relaxed)
    }

    fn try_acquire_blind(&self, tokens_needed: usize) -> bool {
        if self.rate_limiter.try_acquire(tokens_needed) {
            true
        } else {
            self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    pub fn is_configured(&self) -> bool {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.oracle_key.is_some() || guard.r255_key.is_some() || guard.siv_key.is_some()
    }

    pub fn is_r255_configured(&self) -> bool {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.r255_key.is_some()
    }

    pub fn is_previous_r255_configured(&self) -> bool {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.previous_r255_key.is_some()
    }

    pub fn node_id(&self) -> Option<u16> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard
            .oracle_key
            .as_ref()
            .map(|ok| ok.node_id())
            .or_else(|| guard.r255_key.as_ref().map(|rk| rk.node_id()))
    }

    pub fn is_previous_configured(&self) -> bool {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.previous_oracle_key.is_some()
            || guard.previous_r255_key.is_some()
            || guard.previous_siv_key.is_some()
    }

    pub fn previous_node_id(&self) -> Option<u16> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard
            .previous_oracle_key
            .as_ref()
            .map(|ok| ok.node_id())
            .or_else(|| guard.previous_r255_key.as_ref().map(|rk| rk.node_id()))
    }

    fn oracle_key_arc(&self) -> Option<Arc<MonarchOracleNodeKey>> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.oracle_key.clone()
    }

    fn previous_oracle_key_arc(&self) -> Option<Arc<MonarchOracleNodeKey>> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.previous_oracle_key.clone()
    }

    fn r255_key_arc(&self) -> Option<Arc<RistrettoOracleNodeKey>> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.r255_key.clone()
    }

    fn previous_r255_key_arc(&self) -> Option<Arc<RistrettoOracleNodeKey>> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.previous_r255_key.clone()
    }

    fn siv_key_arc(&self) -> Option<Arc<Zeroizing<[u8; 64]>>> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.siv_key.clone()
    }

    fn previous_siv_key_arc(&self) -> Option<Arc<Zeroizing<[u8; 64]>>> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.previous_siv_key.clone()
    }

    pub fn canary_hex(&self) -> Option<String> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        if let Some(ref ok) = guard.oracle_key {
            Some(ok.canary_hex().to_string())
        } else if let Some(ref rk) = guard.r255_key {
            Some(rk.canary_hex().to_string())
        } else {
            guard
                .siv_key
                .as_ref()
                .map(|siv| compute_monarch_siv_canary_hex(siv))
        }
    }

    pub fn r255_canary_hex(&self) -> Option<String> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard
            .r255_key
            .as_ref()
            .map(|rk| rk.canary_hex().to_string())
    }

    pub fn r255_pubkey_hex(&self) -> Option<String> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard
            .r255_key
            .as_ref()
            .map(|rk| HEXLOWER.encode(rk.public_key_bytes()))
    }

    pub fn sev_snp_report_b64(&self) -> Option<String> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.sev_snp_report.clone()
    }

    pub fn previous_canary_hex(&self) -> Option<String> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        if let Some(ref ok) = guard.previous_oracle_key {
            Some(ok.canary_hex().to_string())
        } else if let Some(ref rk) = guard.previous_r255_key {
            Some(rk.canary_hex().to_string())
        } else {
            guard
                .previous_siv_key
                .as_ref()
                .map(|siv| compute_monarch_siv_canary_hex(siv))
        }
    }

    pub fn previous_r255_canary_hex(&self) -> Option<String> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard
            .previous_r255_key
            .as_ref()
            .map(|rk| rk.canary_hex().to_string())
    }

    pub fn populate_status_fields(&self, status_obj: &mut JsonValue) {
        status_obj["monarch_enabled"] = json!(self.is_configured());
        status_obj["monarch_r255_enabled"] = json!(self.is_r255_configured());
        status_obj["monarch_previous_enabled"] = json!(self.is_previous_configured());
        status_obj["monarch_previous_r255_enabled"] = json!(self.is_previous_r255_configured());
        if let Some(node_id) = self.node_id() {
            status_obj["monarch_node_id"] = json!(node_id);
        }
        if let Some(canary) = self.canary_hex() {
            status_obj["monarch_canary"] = json!(canary);
        }
        if let Some(r255_canary) = self.r255_canary_hex() {
            status_obj["monarch_r255_canary"] = json!(r255_canary);
        }
        if let Some(r255_pubkey) = self.r255_pubkey_hex() {
            status_obj["monarch_r255_pubkey_hex"] = json!(r255_pubkey);
        }
        if let Some(report) = self.sev_snp_report_b64() {
            status_obj["sev_snp_report"] = json!(report);
        }
        // Security note (MED-11): surface explicitly that burner alias_siv_key is
        // replicated per unlocked node (1-of-N) rather than threshold-split.
        if self.siv_key_arc().is_some() {
            status_obj["monarch_alias_siv_model"] = json!("replicated_1_of_n");
        }
        if let Some(prev_node_id) = self.previous_node_id() {
            status_obj["monarch_previous_node_id"] = json!(prev_node_id);
        }
        if let Some(prev_canary) = self.previous_canary_hex() {
            status_obj["monarch_previous_canary"] = json!(prev_canary);
        }
        if let Some(prev_r255_canary) = self.previous_r255_canary_hex() {
            status_obj["monarch_previous_r255_canary"] = json!(prev_r255_canary);
        }
        let runtime_invariants = crate::ram::collect_runtime_invariants();
        status_obj["runtime_invariants_digest"] = json!(runtime_invariants.invariants_digest_hex);
        status_obj["runtime_invariants"] = json!(runtime_invariants);
    }
}

pub(crate) fn decode_exact_hex_fixed<const N: usize>(
    raw_hex: &str,
    expected_hex_chars: usize,
    field_name: &str,
) -> Result<Zeroizing<[u8; N]>, String> {
    let trimmed = raw_hex.trim();
    if trimmed.len() != expected_hex_chars || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{field_name} must be exactly {expected_hex_chars} hexadecimal characters"
        ));
    }
    let mut decoded = Zeroizing::new(
        HEXLOWER_PERMISSIVE
            .decode(trimmed.as_bytes())
            .map_err(|_| format!("invalid hex in {field_name}"))?,
    );
    if decoded.len() != N {
        zeroize_with_fence(&mut *decoded);
        return Err(format!("unexpected decoded byte length for {field_name}"));
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&decoded);
    zeroize_with_fence(&mut *decoded);
    Ok(out)
}

impl MonarchOracleState {
    pub async fn handle_eval(&self, mut body: Zeroizing<Vec<u8>>) -> (u16, JsonValue) {
        #[derive(Deserialize, Zeroize)]
        struct BlindEvalRequest {
            #[serde(default)]
            blinded_hex: Option<String>,
            #[serde(default)]
            blinded_batch: Option<Vec<String>>,
            #[serde(default)]
            #[zeroize(skip)]
            key_slot: Option<String>,
        }

        let mut req: BlindEvalRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                zeroize_with_fence(&mut *body);
                return (400, json!({"error": format!("invalid JSON: {e}")}));
            }
        };
        zeroize_with_fence(&mut *body);

        let use_previous = match req.key_slot.as_deref() {
            None | Some("") | Some("active") => false,
            Some("previous") => true,
            Some(_) => {
                req.zeroize();
                return (
                    400,
                    json!({"error": "invalid key_slot (expected 'active' or 'previous')"}),
                );
            }
        };

        let oracle_key = if use_previous {
            match self.previous_oracle_key_arc() {
                Some(k) => k,
                None => {
                    req.zeroize();
                    return (503, json!({"error": "monarch_previous_key_not_loaded"}));
                }
            }
        } else {
            match self.oracle_key_arc() {
                Some(k) => k,
                None => {
                    req.zeroize();
                    return (503, json!({"error": "monarch_oracle_sealed"}));
                }
            }
        };

        match (&req.blinded_hex, &req.blinded_batch) {
            (Some(single_hex), None) => {
                if !self.try_acquire_blind(1) {
                    req.zeroize();
                    return (429, json!({"error": "rate_limit_exceeded"}));
                }

                let mut blinded_512 = match decode_exact_hex_fixed::<VOPRF_ELEMENT_LEN>(
                    single_hex,
                    VOPRF_ELEMENT_HEX_LEN,
                    "blinded_hex",
                ) {
                    Ok(b) => b,
                    Err(msg) => {
                        req.zeroize();
                        return (400, json!({"error": msg}));
                    }
                };
                req.zeroize();

                let key = Arc::clone(&oracle_key);
                let node_id = key.node_id();
                let canary = key.canary_hex().to_string();
                let public_key_hex = HEXLOWER.encode(key.public_key_be());

                let eval_res = tokio::task::spawn_blocking(move || {
                    let res = key
                        .evaluate_batch_with_dleq(&[*blinded_512])
                        .map(|(mut zs, proof)| (Zeroizing::new(zs.remove(0)), proof));
                    zeroize_with_fence(&mut *blinded_512);
                    res
                })
                .await;

                match eval_res {
                    Ok(Ok((mut evaluated_512, proof))) => {
                        let evaluated_hex = HEXLOWER.encode(&*evaluated_512);
                        zeroize_with_fence(&mut *evaluated_512);
                        (
                            200,
                            json!({
                                "evaluated_hex": evaluated_hex,
                                "node_id": node_id,
                                "canary": canary,
                                "public_key_hex": public_key_hex,
                                "dleq_proof": {
                                    "c_hex": HEXLOWER.encode(&proof.c),
                                    "s_hex": HEXLOWER.encode(&proof.s),
                                },
                            }),
                        )
                    }
                    Ok(Err(_)) => (400, json!({"error": "invalid_voprf_element"})),
                    Err(_) => (500, json!({"error": "oracle_evaluation_panicked"})),
                }
            }
            (None, Some(batch)) => {
                if batch.is_empty() || batch.len() > MAX_BLIND_EVAL_BATCH_SIZE {
                    req.zeroize();
                    return (
                        400,
                        json!({"error": format!("blinded_batch must contain 1..={MAX_BLIND_EVAL_BATCH_SIZE} items")}),
                    );
                }

                if !self.try_acquire_blind(batch.len()) {
                    req.zeroize();
                    return (429, json!({"error": "rate_limit_exceeded"}));
                }

                let mut decoded_batch: Vec<Zeroizing<[u8; VOPRF_ELEMENT_LEN]>> =
                    Vec::with_capacity(batch.len());
                for item_hex in batch {
                    match decode_exact_hex_fixed::<VOPRF_ELEMENT_LEN>(
                        item_hex,
                        VOPRF_ELEMENT_HEX_LEN,
                        "blinded_batch item",
                    ) {
                        Ok(arr) => decoded_batch.push(arr),
                        Err(msg) => {
                            for mut prev in decoded_batch {
                                zeroize_with_fence(&mut *prev);
                            }
                            req.zeroize();
                            return (400, json!({"error": msg}));
                        }
                    }
                }
                req.zeroize();

                let key = Arc::clone(&oracle_key);
                let node_id = key.node_id();
                let canary = key.canary_hex().to_string();
                let public_key_hex = HEXLOWER.encode(key.public_key_be());

                let batch_res = tokio::task::spawn_blocking(move || {
                    let raw_slice: Vec<[u8; VOPRF_ELEMENT_LEN]> =
                        decoded_batch.iter().map(|b| **b).collect();
                    let res = key.evaluate_batch_with_dleq(&raw_slice);
                    for mut blinded in decoded_batch {
                        zeroize_with_fence(&mut *blinded);
                    }
                    match res {
                        Ok((mut evaluated, proof)) => {
                            let out_hex: Vec<String> = evaluated
                                .iter_mut()
                                .map(|z| {
                                    let h = HEXLOWER.encode(&*z);
                                    zeroize_with_fence(z);
                                    h
                                })
                                .collect();
                            Ok((out_hex, proof))
                        }
                        Err(_) => Err(()),
                    }
                })
                .await;

                match batch_res {
                    Ok(Ok((evaluated_batch, proof))) => (
                        200,
                        json!({
                            "evaluated_batch": evaluated_batch,
                            "node_id": node_id,
                            "canary": canary,
                            "public_key_hex": public_key_hex,
                            "dleq_proof": {
                                "c_hex": HEXLOWER.encode(&proof.c),
                                "s_hex": HEXLOWER.encode(&proof.s),
                            },
                        }),
                    ),
                    Ok(Err(())) => (400, json!({"error": "invalid_voprf_element"})),
                    Err(_) => (500, json!({"error": "oracle_evaluation_panicked"})),
                }
            }
            _ => {
                req.zeroize();
                (
                    400,
                    json!({"error": "must provide exactly one of blinded_hex or blinded_batch"}),
                )
            }
        }
    }

    pub async fn handle_eval_r255(&self, mut body: Zeroizing<Vec<u8>>) -> (u16, JsonValue) {
        #[derive(Deserialize, Zeroize)]
        struct BlindEvalR255Request {
            #[serde(default)]
            blinded_hex: Option<String>,
            #[serde(default)]
            blinded_batch: Option<Vec<String>>,
            #[serde(default)]
            #[zeroize(skip)]
            key_slot: Option<String>,
        }

        let mut req: BlindEvalR255Request = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                zeroize_with_fence(&mut *body);
                return (400, json!({"error": format!("invalid JSON: {e}")}));
            }
        };
        zeroize_with_fence(&mut *body);

        let use_previous = match req.key_slot.as_deref() {
            None | Some("") | Some("active") => false,
            Some("previous") => true,
            Some(_) => {
                req.zeroize();
                return (
                    400,
                    json!({"error": "invalid key_slot (expected 'active' or 'previous')"}),
                );
            }
        };

        let r255_key = if use_previous {
            match self.previous_r255_key_arc() {
                Some(k) => k,
                None => {
                    req.zeroize();
                    return (503, json!({"error": "monarch_previous_key_not_loaded"}));
                }
            }
        } else {
            match self.r255_key_arc() {
                Some(k) => k,
                None => {
                    req.zeroize();
                    return (503, json!({"error": "monarch_oracle_sealed"}));
                }
            }
        };

        match (&req.blinded_hex, &req.blinded_batch) {
            (Some(single_hex), None) => {
                if !self.try_acquire_blind(1) {
                    req.zeroize();
                    return (429, json!({"error": "rate_limit_exceeded"}));
                }

                let mut blinded_32 = match decode_exact_hex_fixed::<R255_ELEMENT_LEN>(
                    single_hex,
                    R255_ELEMENT_HEX_LEN,
                    "blinded_hex",
                ) {
                    Ok(b) => b,
                    Err(msg) => {
                        req.zeroize();
                        return (400, json!({"error": msg}));
                    }
                };
                req.zeroize();

                let key = Arc::clone(&r255_key);
                let node_id = key.node_id();
                let canary = key.canary_hex().to_string();
                let public_key_hex = HEXLOWER.encode(key.public_key_bytes());

                let eval_res = tokio::task::spawn_blocking(move || {
                    let res = key
                        .evaluate_batch_with_dleq(&[*blinded_32])
                        .map(|(mut zs, proof)| (Zeroizing::new(zs.remove(0)), proof));
                    zeroize_with_fence(&mut *blinded_32);
                    res
                })
                .await;

                match eval_res {
                    Ok(Ok((mut evaluated_32, proof))) => {
                        let evaluated_hex = HEXLOWER.encode(&*evaluated_32);
                        zeroize_with_fence(&mut *evaluated_32);
                        (
                            200,
                            json!({
                                "evaluated_hex": evaluated_hex,
                                "node_id": node_id,
                                "canary": canary,
                                "public_key_hex": public_key_hex,
                                "dleq_proof": {
                                    "c_hex": HEXLOWER.encode(&proof.c_le),
                                    "s_hex": HEXLOWER.encode(&proof.s_le),
                                },
                            }),
                        )
                    }
                    Ok(Err(_)) => (400, json!({"error": "invalid_voprf_element"})),
                    Err(_) => (500, json!({"error": "oracle_evaluation_panicked"})),
                }
            }
            (None, Some(batch)) => {
                if batch.is_empty() || batch.len() > MAX_BLIND_R255_EVAL_BATCH_SIZE {
                    req.zeroize();
                    return (
                        400,
                        json!({"error": format!("blinded_batch must contain 1..={MAX_BLIND_R255_EVAL_BATCH_SIZE} items")}),
                    );
                }

                if !self.try_acquire_blind(batch.len()) {
                    req.zeroize();
                    return (429, json!({"error": "rate_limit_exceeded"}));
                }

                let mut decoded_batch: Vec<Zeroizing<[u8; R255_ELEMENT_LEN]>> =
                    Vec::with_capacity(batch.len());
                for item_hex in batch {
                    match decode_exact_hex_fixed::<R255_ELEMENT_LEN>(
                        item_hex,
                        R255_ELEMENT_HEX_LEN,
                        "blinded_batch item",
                    ) {
                        Ok(arr) => decoded_batch.push(arr),
                        Err(msg) => {
                            for mut prev in decoded_batch {
                                zeroize_with_fence(&mut *prev);
                            }
                            req.zeroize();
                            return (400, json!({"error": msg}));
                        }
                    }
                }
                req.zeroize();

                let key = Arc::clone(&r255_key);
                let node_id = key.node_id();
                let canary = key.canary_hex().to_string();
                let public_key_hex = HEXLOWER.encode(key.public_key_bytes());

                let batch_res = tokio::task::spawn_blocking(move || {
                    let raw_slice: Vec<[u8; R255_ELEMENT_LEN]> =
                        decoded_batch.iter().map(|b| **b).collect();
                    let res = key.evaluate_batch_with_dleq(&raw_slice);
                    for mut blinded in decoded_batch {
                        zeroize_with_fence(&mut *blinded);
                    }
                    match res {
                        Ok((mut evaluated, proof)) => {
                            let out_hex: Vec<String> = evaluated
                                .iter_mut()
                                .map(|z| {
                                    let h = HEXLOWER.encode(&*z);
                                    zeroize_with_fence(z);
                                    h
                                })
                                .collect();
                            Ok((out_hex, proof))
                        }
                        Err(_) => Err(()),
                    }
                })
                .await;

                match batch_res {
                    Ok(Ok((evaluated_batch, proof))) => (
                        200,
                        json!({
                            "evaluated_batch": evaluated_batch,
                            "node_id": node_id,
                            "canary": canary,
                            "public_key_hex": public_key_hex,
                            "dleq_proof": {
                                "c_hex": HEXLOWER.encode(&proof.c_le),
                                "s_hex": HEXLOWER.encode(&proof.s_le),
                            },
                        }),
                    ),
                    Ok(Err(())) => (400, json!({"error": "invalid_voprf_element"})),
                    Err(_) => (500, json!({"error": "oracle_evaluation_panicked"})),
                }
            }
            _ => {
                req.zeroize();
                (
                    400,
                    json!({"error": "must provide exactly one of blinded_hex or blinded_batch"}),
                )
            }
        }
    }

    pub fn handle_burner_encode(&self, mut body: Zeroizing<Vec<u8>>) -> (u16, JsonValue) {
        let Some(siv_key) = self.siv_key_arc() else {
            zeroize_with_fence(&mut *body);
            return (503, json!({"error": "monarch_oracle_sealed"}));
        };

        if !self.try_acquire_blind(1) {
            zeroize_with_fence(&mut *body);
            return (429, json!({"error": "rate_limit_exceeded"}));
        }

        #[derive(Deserialize, Zeroize)]
        struct BurnerEncodeRequest {
            masked_uuid_hex: String,
            alias_index: u16,
            domain: String,
        }

        let mut req: BurnerEncodeRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                zeroize_with_fence(&mut *body);
                return (400, json!({"error": format!("invalid JSON: {e}")}));
            }
        };
        zeroize_with_fence(&mut *body);

        if req.alias_index >= 256 {
            req.zeroize();
            return (400, json!({"error": "invalid_alias_index"}));
        }

        let domain_trimmed = req.domain.trim();
        if domain_trimmed.is_empty()
            || domain_trimmed.len() > 253
            || !domain_trimmed.contains('.')
            || domain_trimmed.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            req.zeroize();
            return (400, json!({"error": "invalid_burner_domain"}));
        }

        let mut masked_uuid =
            match decode_exact_hex_fixed::<16>(&req.masked_uuid_hex, 32, "masked_uuid_hex") {
                Ok(u) => u,
                Err(msg) => {
                    req.zeroize();
                    return (400, json!({"error": msg}));
                }
            };

        let encode_res =
            encode_stateless_burner_alias(&siv_key, &masked_uuid, req.alias_index, &req.domain);
        zeroize_with_fence(&mut *masked_uuid);
        req.zeroize();

        match encode_res {
            Ok(burner_email) => {
                let canary = self.canary_hex().unwrap_or_default();
                (
                    200,
                    json!({
                        "burner_email": burner_email,
                        "canary": canary,
                    }),
                )
            }
            Err(_) => (400, json!({"error": "burner_alias_encode_failed"})),
        }
    }

    pub fn handle_burner_decode(&self, mut body: Zeroizing<Vec<u8>>) -> (u16, JsonValue) {
        let active_siv = self.siv_key_arc();
        let prev_siv = self.previous_siv_key_arc();
        if active_siv.is_none() && prev_siv.is_none() {
            zeroize_with_fence(&mut *body);
            return (503, json!({"error": "monarch_oracle_sealed"}));
        }

        if !self.try_acquire_blind(1) {
            zeroize_with_fence(&mut *body);
            return (429, json!({"error": "rate_limit_exceeded"}));
        }

        #[derive(Deserialize, Zeroize)]
        struct BurnerDecodeRequest {
            recipient_email: String,
        }

        let mut req: BurnerDecodeRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                zeroize_with_fence(&mut *body);
                return (400, json!({"error": format!("invalid JSON: {e}")}));
            }
        };
        zeroize_with_fence(&mut *body);

        let decode_res = active_siv
            .as_ref()
            .and_then(|siv_key| {
                decode_stateless_burner_alias(siv_key, &req.recipient_email, None)
                    .ok()
                    .map(|decoded| (decoded, "active"))
            })
            .or_else(|| {
                prev_siv.as_ref().and_then(|previous_key| {
                    decode_stateless_burner_alias(previous_key, &req.recipient_email, None)
                        .ok()
                        .map(|decoded| (decoded, "previous"))
                })
            });
        req.zeroize();

        match decode_res {
            Some((mut decoded, key_slot)) => {
                let masked_uuid_hex = HEXLOWER.encode(&decoded.account_uuid);
                let alias_index = decoded.alias_index;
                decoded.zeroize();
                (
                    200,
                    json!({
                        "valid": true,
                        "masked_uuid_hex": masked_uuid_hex,
                        "alias_index": alias_index,
                        "key_slot": key_slot,
                    }),
                )
            }
            None => (200, json!({"valid": false})),
        }
    }

    pub fn handle_unseal(
        &self,
        mut body: Zeroizing<Vec<u8>>,
        peer_is_loopback: bool,
    ) -> (u16, JsonValue) {
        if self.ephemeral_r255_locked {
            zeroize_with_fence(&mut *body);
            return (403, json!({"error": "ephemeral_r255_immutable"}));
        }
        if !peer_is_loopback {
            zeroize_with_fence(&mut *body);
            return (403, json!({"error": "loopback_required"}));
        }

        #[derive(Deserialize, Zeroize)]
        struct BlindUnsealRequest {
            #[serde(default)]
            #[zeroize(skip)]
            node_id: Option<u16>,
            #[serde(default)]
            #[zeroize(skip)]
            role: Option<String>,
            #[serde(default)]
            #[zeroize(skip)]
            promote_current_to_previous: Option<bool>,
            #[serde(default)]
            share_token: Option<String>,
            #[serde(default)]
            blind_half_b: Option<String>,
            #[serde(default)]
            scalar_hex: Option<String>,
            #[serde(default)]
            alias_siv_key_hex: Option<String>,
        }

        let mut req: BlindUnsealRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                zeroize_with_fence(&mut *body);
                return (400, json!({"error": format!("invalid JSON: {e}")}));
            }
        };
        zeroize_with_fence(&mut *body);

        let node_id = req.node_id.unwrap_or(1);
        if node_id == 0 {
            req.zeroize();
            return (400, json!({"error": "node_id must be >= 1"}));
        }

        let role_is_previous = match req.role.as_deref() {
            None | Some("") | Some("active") => false,
            Some("previous") => true,
            Some(_) => {
                req.zeroize();
                return (
                    400,
                    json!({"error": "invalid role (expected 'active' or 'previous')"}),
                );
            }
        };
        let promote_current = req.promote_current_to_previous.unwrap_or(false);

        let take_non_empty = |opt: &mut Option<String>| -> Option<Zeroizing<String>> {
            opt.take().and_then(|mut s| {
                let trimmed = s.trim().to_string();
                zeroize_with_fence(&mut s);
                if trimmed.is_empty() {
                    None
                } else {
                    Some(Zeroizing::new(trimmed))
                }
            })
        };

        let share_token = take_non_empty(&mut req.share_token);
        let scalar_hex = take_non_empty(&mut req.scalar_hex);
        let blind_half_b = take_non_empty(&mut req.blind_half_b);
        let alias_siv_hex = take_non_empty(&mut req.alias_siv_key_hex);
        req.zeroize();

        if share_token.is_none()
            && scalar_hex.is_none()
            && blind_half_b.is_none()
            && alias_siv_hex.is_none()
        {
            return (
                400,
                json!({"error": "must provide share_token, blind_half_b, scalar_hex, or alias_siv_key_hex"}),
            );
        }

        let parsed_res = if let Some(mut tok) = share_token {
            let res = parse_monarch_share_token(&tok);
            zeroize_with_fence(&mut *tok);
            res
        } else {
            parse_monarch_keys_from_inputs(node_id, scalar_hex, blind_half_b, alias_siv_hex)
        };

        match parsed_res {
            Ok(parsed) => {
                {
                    let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
                    if role_is_previous {
                        guard.previous_oracle_key = parsed.oracle_key;
                        guard.previous_r255_key = parsed.r255_key;
                        guard.previous_siv_key = parsed.alias_siv_key;
                    } else {
                        if promote_current
                            && (guard.oracle_key.is_some()
                                || guard.r255_key.is_some()
                                || guard.siv_key.is_some())
                        {
                            guard.previous_oracle_key = guard.oracle_key.take();
                            guard.previous_r255_key = guard.r255_key.take();
                            guard.previous_siv_key = guard.siv_key.take();
                        }
                        guard.oracle_key = parsed.oracle_key;
                        guard.sev_snp_report =
                            capture_monarch_sev_snp_report_for_key(parsed.r255_key.as_ref());
                        guard.r255_key = parsed.r255_key;
                        guard.siv_key = parsed.alias_siv_key;
                    }
                }
                let canary = if role_is_previous {
                    self.previous_canary_hex()
                } else {
                    self.canary_hex()
                };
                let r255_canary = if role_is_previous {
                    self.previous_r255_canary_hex()
                } else {
                    self.r255_canary_hex()
                };
                let reported_node_id = if role_is_previous {
                    self.previous_node_id().unwrap_or(node_id)
                } else {
                    self.node_id().unwrap_or(node_id)
                };
                (
                    200,
                    json!({
                        "ok": true,
                        "sealed": !self.is_configured(),
                        "role": if role_is_previous { "previous" } else { "active" },
                        "node_id": reported_node_id,
                        "canary": canary,
                        "r255_enabled": self.is_r255_configured(),
                        "r255_canary": r255_canary,
                        "r255_pubkey_hex": self.r255_pubkey_hex(),
                        "previous_enabled": self.is_previous_configured(),
                        "previous_canary": self.previous_canary_hex(),
                        "previous_r255_canary": self.previous_r255_canary_hex(),
                    }),
                )
            }
            Err(e) => (400, json!({"error": e.to_string()})),
        }
    }

    pub fn handle_retire_previous(
        &self,
        mut body: Zeroizing<Vec<u8>>,
        peer_is_loopback: bool,
    ) -> (u16, JsonValue) {
        zeroize_with_fence(&mut *body);
        if self.ephemeral_r255_locked {
            return (403, json!({"error": "ephemeral_r255_immutable"}));
        }
        if !peer_is_loopback {
            return (403, json!({"error": "loopback_required"}));
        }

        let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
        guard.previous_oracle_key = None;
        guard.previous_r255_key = None;
        guard.previous_siv_key = None;

        (200, json!({"ok": true, "previous_enabled": false}))
    }

    pub fn handle_seal(
        &self,
        mut body: Zeroizing<Vec<u8>>,
        peer_is_loopback: bool,
    ) -> (u16, JsonValue) {
        zeroize_with_fence(&mut *body);
        if self.ephemeral_r255_locked {
            return (403, json!({"error": "ephemeral_r255_immutable"}));
        }
        if !peer_is_loopback {
            return (403, json!({"error": "loopback_required"}));
        }

        let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
        guard.oracle_key = None;
        guard.r255_key = None;
        guard.siv_key = None;
        guard.sev_snp_report = None;
        guard.previous_oracle_key = None;
        guard.previous_r255_key = None;
        guard.previous_siv_key = None;
        drop(guard);

        (200, json!({"ok": true, "sealed": true}))
    }
}

#[cfg(test)]
mod status_tests {
    use super::*;
    use elektrine_core::runtime_invariants::{RUNTIME_INVARIANTS_VERSION, RuntimeInvariants};

    #[test]
    fn populate_status_fields_exposes_verified_runtime_invariants() {
        let state = MonarchOracleState::new(&MonarchBlindOracleConfig::default());
        let mut status = json!({"ok": true});
        state.populate_status_fields(&mut status);

        let inv: RuntimeInvariants =
            serde_json::from_value(status["runtime_invariants"].clone()).expect("valid JSON");
        assert_eq!(inv.version, RUNTIME_INVARIANTS_VERSION);
        assert!(inv.verify_digest());
        assert_eq!(
            status["runtime_invariants_digest"].as_str(),
            Some(inv.invariants_digest_hex.as_str())
        );
    }

    #[test]
    fn monarch_sev_snp_report_data_matches_elixir_domain_binding() {
        let pub_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let expected = Sha512::digest(format!("elektrine-monarch-oracle-v1:{pub_hex}").as_bytes());
        assert_eq!(monarch_sev_snp_report_data(pub_hex), expected.as_slice());
        assert_eq!(
            monarch_sev_snp_report_data(&pub_hex.to_ascii_uppercase()),
            expected.as_slice()
        );
    }

    #[test]
    fn ephemeral_r255_boots_unsealed_with_random_pubkey() {
        let cfg1 = MonarchBlindOracleConfig::from_lookup(|k| match k {
            "ELEKTRINE_MONARCH_EPHEMERAL_R255" => Some("1".to_string()),
            _ => None,
        })
        .expect("ephemeral r255 config");
        let cfg2 = MonarchBlindOracleConfig::from_lookup(|k| match k {
            "ELEKTRINE_MONARCH_EPHEMERAL_R255" => Some("1".to_string()),
            _ => None,
        })
        .expect("ephemeral r255 config 2");

        let k1 = cfg1.r255_key.as_ref().expect("r255 key 1 generated");
        let k2 = cfg2.r255_key.as_ref().expect("r255 key 2 generated");
        assert_ne!(k1.public_key_bytes(), k2.public_key_bytes());

        let expected_hex = HEXLOWER.encode(k1.public_key_bytes());
        let state = MonarchOracleState::new(&cfg1);
        let mut status = json!({"ok": true});
        state.populate_status_fields(&mut status);
        assert_eq!(status["monarch_r255_enabled"], json!(true));
        assert_eq!(
            status["monarch_r255_pubkey_hex"].as_str(),
            Some(expected_hex.as_str())
        );
    }
}
