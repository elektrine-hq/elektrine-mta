use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::*;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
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

fn parse_pinned_tdx_mrtds_from_str(raw: &str) -> Vec<[u8; 48]> {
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

fn parse_pinned_tdx_mrtds_env() -> Vec<[u8; 48]> {
    for var in ["MONARCH_TDX_PINNED_MRTDS", "ELEKTRINE_TDX_PINNED_MRTDS"] {
        if let Ok(raw) = std::env::var(var) {
            let parsed = parse_pinned_tdx_mrtds_from_str(&raw);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    Vec::new()
}

/// Cryptographically verifies a base64-encoded Intel TDX DCAP v4 quote bound to
/// `monarch_sev_snp_report_data(r255_pubkey_hex)` against non-empty `pinned_mrtds`
/// and the pinned Intel SGX Root CA (or `custom_root_ca_der` in tests).
pub fn verify_monarch_tdx_quote_b64(
    quote_b64: &str,
    r255_pubkey_hex: &str,
    pinned_mrtds: &[[u8; 48]],
    now_unix: Option<u64>,
    custom_root_ca_der: Option<&[u8]>,
) -> Result<ParsedTdxQuoteV4, String> {
    if pinned_mrtds.is_empty() {
        return Err("MONARCH_TDX_PINNED_MRTDS must be configured to verify TDX quotes".to_string());
    }
    let raw = BASE64
        .decode(quote_b64.trim().as_bytes())
        .map_err(|_| "invalid base64 in Intel TDX quote".to_string())?;
    let expected_rd = monarch_sev_snp_report_data(r255_pubkey_hex);
    let opts = TdxVerifyOptions {
        pinned_mrtds,
        now_unix,
        custom_root_ca_der,
        expected_qe_mrsigner: None,
        min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
    };
    verify_tdx_quote_v4_full(&raw, &expected_rd, &opts)
        .map_err(|e| format!("Intel TDX DCAP v4 verification failed: {e}"))
}

#[cfg(target_os = "linux")]
fn capture_live_tdx_quote_tsm(report_data: &[u8; 64]) -> Option<Vec<u8>> {
    let tsm_root = std::path::Path::new("/sys/kernel/config/tsm/report");
    if !tsm_root.is_dir() {
        return None;
    }
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).ok()?;
    let dir_name = format!(
        "monarch-tdx-{}-{}",
        std::process::id(),
        HEXLOWER.encode(&nonce)
    );
    let report_dir = tsm_root.join(dir_name);
    fs::create_dir(&report_dir).ok()?;

    let res = (|| -> Option<Vec<u8>> {
        let provider = fs::read_to_string(report_dir.join("provider")).ok()?;
        if !provider.trim().eq_ignore_ascii_case("tdx_guest") {
            return None;
        }
        fs::write(report_dir.join("inblob"), report_data).ok()?;
        let out = fs::read(report_dir.join("outblob")).ok()?;
        if out.len() < TDX_MIN_QUOTE_LEN {
            return None;
        }
        Some(out)
    })();
    let _ = fs::remove_dir(&report_dir);
    res
}

#[cfg(not(target_os = "linux"))]
fn capture_live_tdx_quote_tsm(_report_data: &[u8; 64]) -> Option<Vec<u8>> {
    None
}

fn capture_verified_monarch_tdx_quote_for_key(
    r255_key: Option<&Arc<RistrettoOracleNodeKey>>,
) -> Option<String> {
    let rk = r255_key?;
    let pubkey_hex = HEXLOWER.encode(rk.public_key_bytes());
    let pinned_mrtds = parse_pinned_tdx_mrtds_env();
    if pinned_mrtds.is_empty() {
        return None;
    }
    let now = Some(unix_now_secs());
    let expected_rd = monarch_sev_snp_report_data(&pubkey_hex);
    if let Some(raw_live) = capture_live_tdx_quote_tsm(&expected_rd) {
        let opts = TdxVerifyOptions {
            pinned_mrtds: &pinned_mrtds,
            now_unix: now,
            custom_root_ca_der: None,
            expected_qe_mrsigner: None,
            min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
        };
        if verify_tdx_quote_v4_full(&raw_live, &expected_rd, &opts).is_ok() {
            return Some(BASE64.encode(&raw_live));
        }
        return None;
    }
    // Fail closed on static ELEKTRINE_TDX_QUOTE_B64 unless it passes full DCAP v4
    // verification (PCK chain -> Intel SGX Root CA, QE report binding, MRTD pin,
    // and live report_data match for this node's r255_pubkey_hex).
    let env_b64 = std::env::var("ELEKTRINE_TDX_QUOTE_B64").ok()?;
    let trimmed = env_b64.trim();
    if trimmed.is_empty() {
        return None;
    }
    if verify_monarch_tdx_quote_b64(trimmed, &pubkey_hex, &pinned_mrtds, now, None).is_ok() {
        Some(trimmed.to_string())
    } else {
        None
    }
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

pub const DEFAULT_MONARCH_MAX_QUERIES_PER_HOUR: u64 = 50_000;

pub const DEFAULT_MONARCH_AUTOSEAL_RATE_LIMITED_SPIKE: u64 = 250;

pub const DEFAULT_MONARCH_DEADMAN_TTL_SECS: u64 = 0;

pub const MAX_BLIND_EVAL_BATCH_SIZE: usize = 16;

pub const MAX_BLIND_R255_EVAL_BATCH_SIZE: usize = 64;

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) struct OracleAbuseGuard {
    max_queries_per_hour: u64,
    autoseal_rate_limited_spike: u64,
    hourly_buckets: Mutex<(VecDeque<(u64, u64)>, u64)>,
    spike_buckets: Mutex<(VecDeque<(u64, u64)>, u64)>,
}

impl OracleAbuseGuard {
    pub(crate) fn new(max_queries_per_hour: u64, autoseal_rate_limited_spike: u64) -> Self {
        Self {
            max_queries_per_hour,
            autoseal_rate_limited_spike,
            hourly_buckets: Mutex::new((VecDeque::new(), 0)),
            spike_buckets: Mutex::new((VecDeque::new(), 0)),
        }
    }

    fn push_window(
        buckets: &mut VecDeque<(u64, u64)>,
        total: &mut u64,
        now_sec: u64,
        window_secs: u64,
        delta: u64,
    ) -> u64 {
        let cutoff = now_sec.saturating_sub(window_secs);
        while let Some(&(ts, cnt)) = buckets.front() {
            if ts < cutoff {
                buckets.pop_front();
                *total = total.saturating_sub(cnt);
            } else {
                break;
            }
        }
        if delta > 0 {
            if let Some(back) = buckets.back_mut()
                && back.0 == now_sec
            {
                back.1 = back.1.saturating_add(delta);
            } else {
                buckets.push_back((now_sec, delta));
            }
            *total = total.saturating_add(delta);
        }
        *total
    }

    pub(crate) fn record_query(&self, count: u64, now_sec: u64) -> Result<u64, &'static str> {
        let mut guard = self.hourly_buckets.lock().unwrap_or_else(|e| e.into_inner());
        let (ref mut buckets, ref mut total) = *guard;
        let current = Self::push_window(buckets, total, now_sec, 3600, count);
        if self.max_queries_per_hour > 0 && current > self.max_queries_per_hour {
            return Err("hourly_query_budget_exceeded");
        }
        Ok(current)
    }

    pub(crate) fn record_rate_limited(&self, now_sec: u64) -> Result<u64, &'static str> {
        let mut guard = self.spike_buckets.lock().unwrap_or_else(|e| e.into_inner());
        let (ref mut buckets, ref mut total) = *guard;
        let current = Self::push_window(buckets, total, now_sec, 60, 1);
        if self.autoseal_rate_limited_spike > 0 && current >= self.autoseal_rate_limited_spike {
            return Err("rate_limit_spike_autoseal");
        }
        Ok(current)
    }

    pub(crate) fn queries_last_hour(&self, now_sec: u64) -> u64 {
        let mut guard = self.hourly_buckets.lock().unwrap_or_else(|e| e.into_inner());
        let (ref mut buckets, ref mut total) = *guard;
        Self::push_window(buckets, total, now_sec, 3600, 0)
    }

    pub(crate) fn reset(&self) {
        let mut h = self.hourly_buckets.lock().unwrap_or_else(|e| e.into_inner());
        h.0.clear();
        h.1 = 0;
        let mut s = self.spike_buckets.lock().unwrap_or_else(|e| e.into_inner());
        s.0.clear();
        s.1 = 0;
    }
}

pub(crate) struct DeadmanSwitchState {
    ttl_secs: u64,
    pubkey: Option<[u8; 32]>,
    deadline_unix: AtomicU64,
    last_heartbeat_ts: AtomicU64,
}

impl DeadmanSwitchState {
    pub(crate) fn new(ttl_secs: u64, pubkey: Option<[u8; 32]>, armed_now: bool) -> Self {
        let initial_deadline = if ttl_secs > 0 && armed_now {
            unix_now_secs().saturating_add(ttl_secs)
        } else {
            0
        };
        Self {
            ttl_secs,
            pubkey,
            deadline_unix: AtomicU64::new(initial_deadline),
            last_heartbeat_ts: AtomicU64::new(0),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.ttl_secs > 0
    }

    pub(crate) fn arm(&self, now_sec: u64) {
        if self.ttl_secs > 0 {
            self.deadline_unix
                .store(now_sec.saturating_add(self.ttl_secs), Ordering::SeqCst);
        }
    }

    pub(crate) fn deadline_unix(&self) -> u64 {
        self.deadline_unix.load(Ordering::SeqCst)
    }

    pub(crate) fn is_expired(&self, now_sec: u64) -> bool {
        if self.ttl_secs == 0 {
            return false;
        }
        let deadline = self.deadline_unix.load(Ordering::SeqCst);
        deadline > 0 && now_sec >= deadline
    }

    #[cfg(test)]
    pub(crate) fn set_deadline_for_test(&self, deadline_unix: u64) {
        self.deadline_unix.store(deadline_unix, Ordering::SeqCst);
    }

    pub(crate) fn verify_and_renew(
        &self,
        ts_unix: Option<u64>,
        requested_ttl: Option<u64>,
        sig_hex: Option<&str>,
        peer_is_control: bool,
        now_sec: u64,
    ) -> Result<u64, (u16, &'static str)> {
        if self.ttl_secs == 0 {
            return Err((400, "deadman_switch_disabled"));
        }
        let eff_ttl = requested_ttl
            .unwrap_or(self.ttl_secs)
            .clamp(60.min(self.ttl_secs), self.ttl_secs);

        if let Some(pk) = self.pubkey {
            let ts = ts_unix.ok_or((400, "missing_heartbeat_timestamp"))?;
            if now_sec.abs_diff(ts) > 300 {
                return Err((401, "heartbeat_timestamp_out_of_window"));
            }
            let prev = self.last_heartbeat_ts.load(Ordering::SeqCst);
            if ts <= prev {
                return Err((401, "heartbeat_timestamp_replayed"));
            }
            let sig_raw = sig_hex
                .map(str::trim)
                .filter(|s| s.len() == 128)
                .ok_or((401, "missing_or_invalid_heartbeat_signature"))?;
            let sig_bytes = HEXLOWER_PERMISSIVE
                .decode(sig_raw.as_bytes())
                .map_err(|_| (401, "invalid_heartbeat_signature_hex"))?;
            if sig_bytes.len() != 64 {
                return Err((401, "invalid_heartbeat_signature_length"));
            }
            let msg = format!("elektrine-monarch-deadman-v1:{ts}:{eff_ttl}");
            let verifier = UnparsedPublicKey::new(&ED25519, &pk);
            if verifier.verify(msg.as_bytes(), &sig_bytes).is_err() {
                return Err((401, "invalid_heartbeat_signature"));
            }
            self.last_heartbeat_ts.store(ts, Ordering::SeqCst);
        } else if !peer_is_control {
            return Err((403, "heartbeat_requires_control_peer_or_ed25519_key"));
        }

        let new_deadline = now_sec.saturating_add(eff_ttl);
        self.deadline_unix.store(new_deadline, Ordering::SeqCst);
        Ok(new_deadline)
    }
}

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
    pub max_queries_per_hour: u64,
    pub autoseal_rate_limited_spike: u64,
    pub deadman_ttl_secs: u64,
    pub deadman_pubkey: Option<[u8; 32]>,
    pub r255_threshold: u16,
    pub r255_max_signers: u16,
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
            max_queries_per_hour: DEFAULT_MONARCH_MAX_QUERIES_PER_HOUR,
            autoseal_rate_limited_spike: DEFAULT_MONARCH_AUTOSEAL_RATE_LIMITED_SPIKE,
            deadman_ttl_secs: DEFAULT_MONARCH_DEADMAN_TTL_SECS,
            deadman_pubkey: None,
            r255_threshold: 2,
            r255_max_signers: 3,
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

        let max_queries_per_hour = match lookup("ELEKTRINE_MONARCH_MAX_QUERIES_PER_HOUR") {
            Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
                MonarchError::Io(io::Error::other(
                    "invalid ELEKTRINE_MONARCH_MAX_QUERIES_PER_HOUR: expected u64",
                ))
            })?,
            None => DEFAULT_MONARCH_MAX_QUERIES_PER_HOUR,
        };

        let autoseal_rate_limited_spike =
            match lookup("ELEKTRINE_MONARCH_AUTOSEAL_RATE_LIMITED_SPIKE") {
                Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
                    MonarchError::Io(io::Error::other(
                        "invalid ELEKTRINE_MONARCH_AUTOSEAL_RATE_LIMITED_SPIKE: expected u64",
                    ))
                })?,
                None => DEFAULT_MONARCH_AUTOSEAL_RATE_LIMITED_SPIKE,
            };

        let deadman_ttl_secs = match lookup("ELEKTRINE_MONARCH_DEADMAN_TTL_SECS") {
            Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
                MonarchError::Io(io::Error::other(
                    "invalid ELEKTRINE_MONARCH_DEADMAN_TTL_SECS: expected u64",
                ))
            })?,
            None => DEFAULT_MONARCH_DEADMAN_TTL_SECS,
        };

        let deadman_pubkey = match lookup("ELEKTRINE_MONARCH_DEADMAN_PUBKEY_HEX") {
            Some(raw) => {
                let decoded = decode_exact_hex_fixed::<32>(
                    &raw,
                    64,
                    "ELEKTRINE_MONARCH_DEADMAN_PUBKEY_HEX",
                )
                .map_err(|e| MonarchError::Io(io::Error::other(e)))?;
                Some(*decoded)
            }
            None => None,
        };

        let r255_threshold = match lookup("ELEKTRINE_MONARCH_THRESHOLD") {
            Some(raw) => raw.trim().parse::<u16>().unwrap_or(2).clamp(2, 16),
            None => 2,
        };
        let r255_max_signers = match lookup("ELEKTRINE_MONARCH_NODES") {
            Some(raw) => raw
                .trim()
                .parse::<u16>()
                .unwrap_or(3)
                .clamp(r255_threshold, 16),
            None => r255_threshold.max(3),
        };

        Ok(Self {
            oracle_key,
            r255_key,
            alias_siv_key,
            blind_rps,
            blind_burst,
            max_queries_per_hour,
            autoseal_rate_limited_spike,
            deadman_ttl_secs,
            deadman_pubkey,
            r255_threshold,
            r255_max_signers,
            oracle_only,
            ephemeral_r255_locked: ephemeral_r255,
        })
    }
}

struct CachedR255PssProposal {
    target_epoch: u64,
    sender_node_id: u16,
    threshold: u16,
    max_signers: u16,
    peer_pks: BTreeMap<u16, [u8; PSS_TRANSPORT_PK_LEN]>,
    commitments: Vec<[u8; R255_ELEMENT_LEN]>,
    sealed_deltas: serde_json::Map<String, JsonValue>,
}

struct MonarchRuntimeKeys {
    oracle_key: Option<Arc<MonarchOracleNodeKey>>,
    r255_key: Option<Arc<RistrettoOracleNodeKey>>,
    r255_pss_epoch: u64,
    pending_r255_pss_proposal: Option<CachedR255PssProposal>,
    siv_key: Option<Arc<Zeroizing<[u8; 64]>>>,
    sev_snp_report: Option<String>,
    tdx_quote: Option<String>,
    previous_oracle_key: Option<Arc<MonarchOracleNodeKey>>,
    previous_r255_key: Option<Arc<RistrettoOracleNodeKey>>,
    previous_siv_key: Option<Arc<Zeroizing<[u8; 64]>>>,
    auto_seal_reason: Option<String>,
    auto_sealed_at_unix: Option<u64>,
}

fn load_or_generate_r255_pss_identity_keypair() -> Ed25519KeyPair {
    for env_name in [
        "MONARCH_PSS_IDENTITY_SEED_HEX",
        "MONARCH_FROST_DKG_IDENTITY_SEED_HEX",
    ] {
        if let Ok(raw) = std::env::var(env_name) {
            let trimmed = raw.trim();
            if let Ok(bytes) = HEXLOWER_PERMISSIVE.decode(trimmed.as_bytes())
                && bytes.len() == 32
                && let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(&bytes)
            {
                return kp;
            }
        }
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).expect("OS CSPRNG unavailable for R255 PSS identity key");
    Ed25519KeyPair::from_seed_unchecked(&*seed).expect("valid 32-byte Ed25519 seed")
}

fn parse_r255_pss_peer_identities_env() -> BTreeMap<u16, [u8; 32]> {
    let mut map = BTreeMap::new();
    for env_name in [
        "MONARCH_PSS_PEER_IDENTITIES",
        "MONARCH_FROST_DKG_PEER_IDENTITIES",
    ] {
        if let Ok(raw) = std::env::var(env_name) {
            for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((id_str, pk_hex)) = entry.split_once(':')
                    && let Ok(nid) = id_str.trim().parse::<u16>()
                    && nid > 0
                    && let Ok(bytes) = HEXLOWER_PERMISSIVE.decode(pk_hex.trim().as_bytes())
                    && bytes.len() == 32
                {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    map.entry(nid).or_insert(arr);
                }
            }
        }
    }
    map
}

pub fn canonical_r255_pss_transport_payload(transport_pubkey_hex: &str) -> String {
    format!(
        "elektrine-monarch-pss-transport-v1\nprotocol=r255\ntransport_pubkey={}\n",
        transport_pubkey_hex.trim().to_ascii_lowercase()
    )
}

pub struct MonarchOracleState {
    keys: RwLock<MonarchRuntimeKeys>,
    pss_transport_kp: PssTransportKeypair,
    pss_identity_kp: Ed25519KeyPair,
    pss_peer_identities: RwLock<BTreeMap<u16, [u8; 32]>>,
    rate_limiter: BlindTokenBucket,
    abuse_guard: OracleAbuseGuard,
    deadman: DeadmanSwitchState,
    rate_limited_total: AtomicU64,
    auto_seals_total: AtomicU64,
    r255_threshold: u16,
    r255_max_signers: u16,
    ephemeral_r255_locked: bool,
}

impl MonarchOracleState {
    pub fn new(cfg: &MonarchBlindOracleConfig) -> Self {
        let effective_threshold = if cfg.r255_threshold != 2 {
            cfg.r255_threshold.clamp(2, 16)
        } else {
            cfg.r255_key
                .as_ref()
                .map(|k| k.threshold())
                .unwrap_or(2)
                .clamp(2, 16)
        };
        let r255_key = cfg.r255_key.as_ref().map(|k| {
            if k.threshold() == effective_threshold {
                Arc::clone(k)
            } else {
                let raw = k.to_scalar_le_zeroizing();
                match RistrettoOracleNodeKey::from_raw_scalar_le_with_threshold(
                    &raw,
                    k.node_id(),
                    effective_threshold,
                ) {
                    Ok(updated) => Arc::new(updated),
                    Err(_) => Arc::clone(k),
                }
            }
        });
        let sev_snp_report = capture_monarch_sev_snp_report_for_key(r255_key.as_ref());
        let tdx_quote = if sev_snp_report.is_none() {
            capture_verified_monarch_tdx_quote_for_key(r255_key.as_ref())
        } else {
            None
        };
        let initially_unsealed =
            cfg.oracle_key.is_some() || r255_key.is_some() || cfg.alias_siv_key.is_some();
        Self {
            keys: RwLock::new(MonarchRuntimeKeys {
                oracle_key: cfg.oracle_key.clone(),
                r255_key,
                r255_pss_epoch: 1,
                pending_r255_pss_proposal: None,
                siv_key: cfg.alias_siv_key.clone(),
                sev_snp_report,
                tdx_quote,
                previous_oracle_key: None,
                previous_r255_key: None,
                previous_siv_key: None,
                auto_seal_reason: None,
                auto_sealed_at_unix: None,
            }),
            pss_transport_kp: PssTransportKeypair::generate()
                .expect("OS CSPRNG unavailable for R255 PSS transport key"),
            pss_identity_kp: load_or_generate_r255_pss_identity_keypair(),
            pss_peer_identities: RwLock::new(parse_r255_pss_peer_identities_env()),
            rate_limiter: BlindTokenBucket::new(cfg.blind_rps, cfg.blind_burst),
            abuse_guard: OracleAbuseGuard::new(
                cfg.max_queries_per_hour,
                cfg.autoseal_rate_limited_spike,
            ),
            deadman: DeadmanSwitchState::new(
                cfg.deadman_ttl_secs,
                cfg.deadman_pubkey,
                initially_unsealed,
            ),
            rate_limited_total: AtomicU64::new(0),
            auto_seals_total: AtomicU64::new(0),
            r255_threshold: effective_threshold,
            r255_max_signers: cfg.r255_max_signers.clamp(effective_threshold, 16),
            ephemeral_r255_locked: cfg.ephemeral_r255_locked,
        }
    }

    pub fn set_pss_peer_identities(&self, peers: BTreeMap<u16, [u8; 32]>) {
        if let Ok(mut guard) = self.pss_peer_identities.write() {
            *guard = peers;
        }
    }

    pub fn r255_pss_transport_pubkey_hex(&self) -> String {
        HEXLOWER.encode(&self.pss_transport_kp.public_key_bytes())
    }

    pub fn r255_pss_identity_pubkey_hex(&self) -> String {
        HEXLOWER.encode(self.pss_identity_kp.public_key().as_ref())
    }

    pub fn r255_pss_transport_pubkey_sig_hex(&self) -> String {
        let pk_hex = self.r255_pss_transport_pubkey_hex();
        let payload = canonical_r255_pss_transport_payload(&pk_hex);
        HEXLOWER.encode(self.pss_identity_kp.sign(payload.as_bytes()).as_ref())
    }

    /// Returns this node's signed X25519 PSS transport public key for R255 OPRF PSS
    /// (`GET /api/v1/blind/r255/pss/transport-pubkey`).
    pub fn handle_r255_pss_transport_pubkey(&self) -> (u16, JsonValue) {
        (
            200,
            json!({
                "ok": true,
                "protocol": "r255",
                "transport_pubkey_hex": self.r255_pss_transport_pubkey_hex(),
                "identity_pubkey_hex": self.r255_pss_identity_pubkey_hex(),
                "transport_pubkey_sig_hex": self.r255_pss_transport_pubkey_sig_hex(),
            }),
        )
    }

    fn verify_peer_r255_pss_transport_sig(
        &self,
        peer_node_id: u16,
        pk_hex: &str,
        sig_hex: Option<&str>,
    ) -> Result<(), String> {
        let pinned_pk = {
            let guard = self
                .pss_peer_identities
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if guard.is_empty() {
                return Err(
                    "MONARCH_PSS_PEER_IDENTITIES must be configured for R255 PSS peer transport key verification"
                        .to_string(),
                );
            }
            guard.get(&peer_node_id).copied()
        };
        let Some(identity_pk) = pinned_pk else {
            return Err(format!(
                "missing pinned PSS identity pubkey for peer node_id {peer_node_id}"
            ));
        };
        let Some(sig_raw) = sig_hex.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(format!(
                "missing transport_pubkey_sig_hex for peer node_id {peer_node_id}"
            ));
        };
        let sig_bytes = HEXLOWER_PERMISSIVE
            .decode(sig_raw.as_bytes())
            .map_err(|_| "invalid transport_pubkey_sig_hex".to_string())?;
        if sig_bytes.len() != 64 {
            return Err("transport_pubkey_sig_hex must be 64 bytes".to_string());
        }
        let payload = canonical_r255_pss_transport_payload(pk_hex);
        UnparsedPublicKey::new(&ED25519, &identity_pk)
            .verify(payload.as_bytes(), &sig_bytes)
            .map_err(|_| format!("invalid R255 PSS transport pubkey signature for node {peer_node_id}"))
    }

    pub fn rate_limited_count(&self) -> u64 {
        self.rate_limited_total.load(Ordering::Relaxed)
    }

    pub fn auto_seals_count(&self) -> u64 {
        self.auto_seals_total.load(Ordering::Relaxed)
    }

    pub fn queries_last_hour(&self) -> u64 {
        self.abuse_guard.queries_last_hour(unix_now_secs())
    }

    pub fn r255_pss_epoch(&self) -> u64 {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .r255_pss_epoch
    }

    pub fn auto_seal_reason(&self) -> Option<String> {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .auto_seal_reason
            .clone()
    }

    /// Immediately zeroes all oracle key shares in RAM and records the auto-seal reason.
    /// Returns `true` if the node had live keys that were sealed.
    pub fn auto_seal(&self, reason: &str) -> bool {
        if self.ephemeral_r255_locked {
            return false;
        }
        let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let had_keys = guard.oracle_key.is_some()
            || guard.r255_key.is_some()
            || guard.siv_key.is_some()
            || guard.previous_oracle_key.is_some()
            || guard.previous_r255_key.is_some()
            || guard.previous_siv_key.is_some();
        guard.oracle_key = None;
        guard.r255_key = None;
        guard.pending_r255_pss_proposal = None;
        guard.siv_key = None;
        guard.sev_snp_report = None;
        guard.tdx_quote = None;
        guard.previous_oracle_key = None;
        guard.previous_r255_key = None;
        guard.previous_siv_key = None;
        guard.auto_seal_reason = Some(reason.to_string());
        guard.auto_sealed_at_unix = Some(unix_now_secs());
        drop(guard);
        if had_keys {
            self.auto_seals_total.fetch_add(1, Ordering::Relaxed);
            eprintln!("WARN: monarch oracle auto-sealed: reason={reason}");
        }
        had_keys
    }

    /// Checks whether the dead-man's switch deadline has elapsed and auto-seals if so.
    pub fn check_deadman_switch(&self) -> bool {
        let now = unix_now_secs();
        if self.deadman.is_expired(now) {
            let _ = self.auto_seal("deadman_switch_expired");
            return true;
        }
        false
    }

    pub fn deadman_requires_pubkey(&self) -> bool {
        self.deadman.pubkey.is_some()
    }

    fn try_acquire_blind(&self, tokens_needed: usize) -> Result<(), (u16, &'static str)> {
        if self.check_deadman_switch() {
            return Err((503, "monarch_deadman_sealed"));
        }
        let now = unix_now_secs();
        if !self.rate_limiter.try_acquire(tokens_needed) {
            self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
            if let Err(reason) = self.abuse_guard.record_rate_limited(now) {
                self.auto_seal(reason);
                return Err((503, "monarch_auto_sealed"));
            }
            return Err((429, "rate_limit_exceeded"));
        }
        if let Err(reason) = self.abuse_guard.record_query(tokens_needed as u64, now) {
            self.auto_seal(reason);
            return Err((503, "monarch_auto_sealed"));
        }
        Ok(())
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

    pub fn tdx_quote_b64(&self) -> Option<String> {
        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        guard.tdx_quote.clone()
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
            status_obj["tee_vendor"] = json!("amd_sev_snp");
        } else if let Some(tdx_q) = self.tdx_quote_b64().or_else(|| {
            let r255_arc = self.r255_key_arc();
            capture_verified_monarch_tdx_quote_for_key(r255_arc.as_ref())
        }) {
            status_obj["tdx_quote"] = json!(tdx_q);
            status_obj["tee_vendor"] = json!("intel_tdx");
        } else {
            status_obj["tee_vendor"] = json!("none");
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
        let now = unix_now_secs();
        status_obj["monarch_r255_pss_epoch"] = json!(self.r255_pss_epoch());
        status_obj["monarch_queries_last_hour"] = json!(self.abuse_guard.queries_last_hour(now));
        status_obj["monarch_max_queries_per_hour"] = json!(self.abuse_guard.max_queries_per_hour);
        status_obj["monarch_auto_seals_total"] = json!(self.auto_seals_count());
        {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            status_obj["monarch_auto_sealed"] = json!(guard.auto_seal_reason.is_some());
            if let Some(ref reason) = guard.auto_seal_reason {
                status_obj["monarch_auto_seal_reason"] = json!(reason);
            }
            if let Some(ts) = guard.auto_sealed_at_unix {
                status_obj["monarch_auto_sealed_at"] = json!(ts);
            }
        }
        status_obj["deadman_enabled"] = json!(self.deadman.enabled());
        if self.deadman.enabled() {
            let deadline = self.deadman.deadline_unix();
            status_obj["deadman_ttl_secs"] = json!(self.deadman.ttl_secs);
            status_obj["deadman_deadline_unix"] = json!(deadline);
            status_obj["deadman_remaining_secs"] = json!(deadline.saturating_sub(now));
            status_obj["deadman_signed_only"] = json!(self.deadman.pubkey.is_some());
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
                if let Err((code, err)) = self.try_acquire_blind(1) {
                    req.zeroize();
                    return (code, json!({"error": err}));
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

                if let Err((code, err)) = self.try_acquire_blind(batch.len()) {
                    req.zeroize();
                    return (code, json!({"error": err}));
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
                if let Err((code, err)) = self.try_acquire_blind(1) {
                    req.zeroize();
                    return (code, json!({"error": err}));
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

                if let Err((code, err)) = self.try_acquire_blind(batch.len()) {
                    req.zeroize();
                    return (code, json!({"error": err}));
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

        if let Err((code, err)) = self.try_acquire_blind(1) {
            zeroize_with_fence(&mut *body);
            return (code, json!({"error": err}));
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

        if let Err((code, err)) = self.try_acquire_blind(1) {
            zeroize_with_fence(&mut *body);
            return (code, json!({"error": err}));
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
                        let r255_with_threshold = parsed.r255_key.map(|k| {
                            let raw = k.to_scalar_le_zeroizing();
                            match RistrettoOracleNodeKey::from_raw_scalar_le_with_threshold(
                                &raw,
                                k.node_id(),
                                self.r255_threshold,
                            ) {
                                Ok(updated) => Arc::new(updated),
                                Err(_) => k,
                            }
                        });
                        guard.sev_snp_report =
                            capture_monarch_sev_snp_report_for_key(r255_with_threshold.as_ref());
                        guard.tdx_quote = if guard.sev_snp_report.is_none() {
                            capture_verified_monarch_tdx_quote_for_key(r255_with_threshold.as_ref())
                        } else {
                            None
                        };
                        guard.r255_key = r255_with_threshold;
                        guard.r255_pss_epoch = 1;
                        guard.pending_r255_pss_proposal = None;
                        guard.siv_key = parsed.alias_siv_key;
                        guard.auto_seal_reason = None;
                        guard.auto_sealed_at_unix = None;
                    }
                }
                if !role_is_previous {
                    self.abuse_guard.reset();
                    self.deadman.arm(unix_now_secs());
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
        guard.pending_r255_pss_proposal = None;
        guard.siv_key = None;
        guard.sev_snp_report = None;
        guard.tdx_quote = None;
        guard.previous_oracle_key = None;
        guard.previous_r255_key = None;
        guard.previous_siv_key = None;
        drop(guard);

        (200, json!({"ok": true, "sealed": true}))
    }

    /// Renews the dead-man's switch deadline (requires valid Ed25519 signature when
    /// `ELEKTRINE_MONARCH_DEADMAN_PUBKEY_HEX` is configured, or admin control peer otherwise).
    pub fn handle_heartbeat(
        &self,
        mut body: Zeroizing<Vec<u8>>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize, Default)]
        struct HeartbeatReq {
            #[serde(default)]
            timestamp_unix: Option<u64>,
            #[serde(default)]
            ttl_secs: Option<u64>,
            #[serde(default)]
            signature_hex: Option<String>,
        }
        let req: HeartbeatReq = if body.is_empty() {
            HeartbeatReq::default()
        } else {
            match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    zeroize_with_fence(&mut *body);
                    return (400, json!({"error": format!("invalid JSON: {e}")}));
                }
            }
        };
        zeroize_with_fence(&mut *body);
        let now = unix_now_secs();
        match self.deadman.verify_and_renew(
            req.timestamp_unix,
            req.ttl_secs,
            req.signature_hex.as_deref(),
            peer_is_control,
            now,
        ) {
            Ok(deadline) => (
                200,
                json!({
                    "ok": true,
                    "deadman_deadline_unix": deadline,
                    "deadman_remaining_secs": deadline.saturating_sub(now),
                }),
            ),
            Err((status, err)) => (status, json!({"error": err})),
        }
    }

    /// Round 1 of Ristretto255 OPRF zero-sum Feldman VSS Proactive Secret Sharing (PSS).
    /// Requires `peer_transport_pubkeys` and encrypts every recipient's delta end-to-end
    /// with X25519 + HKDF-SHA256 + XChaCha20-Poly1305 so the coordinator never sees plaintext deltas.
    pub fn handle_r255_pss_propose(
        &self,
        mut body: Zeroizing<Vec<u8>>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            #[serde(default)]
            threshold: Option<u16>,
            #[serde(default)]
            max_signers: Option<u16>,
            peer_transport_pubkeys: HashMap<String, String>,
            #[serde(default)]
            peer_transport_pubkey_sigs: HashMap<String, String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(&body);
        zeroize_with_fence(&mut *body);
        if self.ephemeral_r255_locked {
            return (403, json!({"error": "ephemeral_r255_immutable"}));
        }
        if !peer_is_control {
            return (
                403,
                json!({"error": "r255 pss/propose requires admin control peer"}),
            );
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({"error": "invalid r255 pss/propose JSON body (requires peer_transport_pubkeys)"}),
                );
            }
        };
        let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let Some(ref rk) = guard.r255_key else {
            return (503, json!({"error": "monarch_oracle_sealed"}));
        };
        let node_id = rk.node_id();
        let expected_threshold = rk.threshold().max(2);
        let epoch = guard.r255_pss_epoch;
        if let Some(req_t) = req.threshold
            && req_t != expected_threshold
        {
            return (
                400,
                json!({
                    "error": format!(
                        "r255 pss/propose threshold mismatch: expected {expected_threshold}"
                    )
                }),
            );
        }
        let threshold = expected_threshold;
        let max_signers = req.max_signers.unwrap_or(self.r255_max_signers);
        let target_epoch = epoch.saturating_add(1);

        let mut peer_pks: BTreeMap<u16, [u8; PSS_TRANSPORT_PK_LEN]> = BTreeMap::new();
        for recv_id in 1..=max_signers {
            let id_key = recv_id.to_string();
            let Some(pk_hex) = req.peer_transport_pubkeys.get(&id_key) else {
                return (
                    400,
                    json!({"error": format!("missing peer_transport_pubkeys entry for node {recv_id}")}),
                );
            };
            if let Err(e) = self.verify_peer_r255_pss_transport_sig(
                recv_id,
                pk_hex,
                req.peer_transport_pubkey_sigs.get(&id_key).map(String::as_str),
            ) {
                return (403, json!({"error": e}));
            }
            let pk_bytes = match decode_exact_hex_fixed::<PSS_TRANSPORT_PK_LEN>(
                pk_hex,
                PSS_TRANSPORT_PK_LEN * 2,
                "peer_transport_pubkey",
            ) {
                Ok(b) => *b,
                Err(msg) => return (400, json!({"error": msg})),
            };
            peer_pks.insert(recv_id, pk_bytes);
        }

        if let Some(ref cached) = guard.pending_r255_pss_proposal
            && cached.target_epoch == target_epoch
        {
            if cached.sender_node_id != node_id
                || cached.threshold != threshold
                || cached.max_signers != max_signers
                || cached.peer_pks != peer_pks
            {
                return (
                    409,
                    json!({"error": "cached r255 pss proposal parameters mismatch for target_epoch"}),
                );
            }
            let commitments_hex: Vec<String> = cached
                .commitments
                .iter()
                .map(|c| HEXLOWER.encode(c))
                .collect();
            let sealed_deltas = cached.sealed_deltas.clone();
            drop(guard);
            return (
                200,
                json!({
                    "ok": true,
                    "sender_node_id": node_id,
                    "sender_transport_pubkey_hex": self.r255_pss_transport_pubkey_hex(),
                    "sender_identity_pubkey_hex": self.r255_pss_identity_pubkey_hex(),
                    "sender_transport_pubkey_sig_hex": self.r255_pss_transport_pubkey_sig_hex(),
                    "threshold": threshold,
                    "max_signers": max_signers,
                    "current_epoch": epoch,
                    "target_epoch": target_epoch,
                    "commitments_hex": commitments_hex,
                    "sealed_deltas": sealed_deltas,
                }),
            );
        }

        match r255_pss_generate_contribution(node_id, threshold, max_signers) {
            Ok(contrib) => {
                let mut sealed_deltas = serde_json::Map::new();
                for (recv_id, delta) in &contrib.deltas {
                    let Some(recv_pk) = peer_pks.get(recv_id) else {
                        return (500, json!({"error": "missing recipient transport key"}));
                    };
                    let sealed = match pss_seal_scalar(
                        &self.pss_transport_kp,
                        recv_pk,
                        "r255_pss",
                        "r255_oprf",
                        target_epoch,
                        node_id,
                        *recv_id,
                        delta,
                    ) {
                        Ok(s) => s,
                        Err(e) => return (400, json!({"error": e.to_string()})),
                    };
                    sealed_deltas.insert(
                        recv_id.to_string(),
                        JsonValue::String(BASE64.encode(&sealed)),
                    );
                }
                let commitments_hex: Vec<String> = contrib
                    .commitments
                    .iter()
                    .map(|c| HEXLOWER.encode(c))
                    .collect();
                guard.pending_r255_pss_proposal = Some(CachedR255PssProposal {
                    target_epoch,
                    sender_node_id: contrib.sender_node_id,
                    threshold,
                    max_signers,
                    peer_pks,
                    commitments: contrib.commitments.clone(),
                    sealed_deltas: sealed_deltas.clone(),
                });
                drop(guard);
                (
                    200,
                    json!({
                        "ok": true,
                        "sender_node_id": contrib.sender_node_id,
                        "sender_transport_pubkey_hex": self.r255_pss_transport_pubkey_hex(),
                        "sender_identity_pubkey_hex": self.r255_pss_identity_pubkey_hex(),
                        "sender_transport_pubkey_sig_hex": self.r255_pss_transport_pubkey_sig_hex(),
                        "threshold": threshold,
                        "max_signers": max_signers,
                        "current_epoch": epoch,
                        "target_epoch": target_epoch,
                        "commitments_hex": commitments_hex,
                        "sealed_deltas": sealed_deltas,
                    }),
                )
            }
            Err(e) => (400, json!({"error": e.to_string()})),
        }
    }

    /// Round 2 of Ristretto255 OPRF PSS: decrypts end-to-end sealed deltas, verifies all
    /// zero-constant Feldman commitments, rotates this node's Shamir share in RAM without
    /// changing the group secret `K`, increments `r255_pss_epoch`, and recaptures the
    /// SEV-SNP attestation report.
    pub fn handle_r255_pss_apply(
        &self,
        mut body: Zeroizing<Vec<u8>>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct SealedDeltaItem {
            sender_node_id: u16,
            sender_transport_pubkey_hex: String,
            #[serde(default)]
            sender_transport_pubkey_sig_hex: Option<String>,
            sealed_delta_b64: String,
            commitments_hex: Vec<String>,
        }
        #[derive(Deserialize)]
        struct Req {
            expected_epoch: u64,
            contributions: Vec<SealedDeltaItem>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(&body);
        zeroize_with_fence(&mut *body);
        if self.ephemeral_r255_locked {
            return (403, json!({"error": "ephemeral_r255_immutable"}));
        }
        if !peer_is_control {
            return (
                403,
                json!({"error": "r255 pss/apply requires admin control peer"}),
            );
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({"error": "invalid r255 pss/apply JSON body"})),
        };
        if req.contributions.is_empty() || req.contributions.len() > 16 {
            return (
                400,
                json!({"error": "contributions must contain 1..=16 entries"}),
            );
        }

        let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let Some(ref cur_key) = guard.r255_key else {
            return (503, json!({"error": "monarch_oracle_sealed"}));
        };
        if req.expected_epoch != guard.r255_pss_epoch {
            return (
                409,
                json!({
                    "error": "pss epoch mismatch",
                    "current_epoch": guard.r255_pss_epoch,
                }),
            );
        }
        let target_epoch = guard.r255_pss_epoch.saturating_add(1);
        let cur_node_id = cur_key.node_id();
        let expected_threshold = cur_key.threshold().max(2);
        let expected_degree = (expected_threshold as usize) - 1;

        let mut seen_senders = BTreeSet::new();
        let mut decoded: Vec<([u8; R255_SCALAR_LEN], Vec<[u8; R255_ELEMENT_LEN]>)> =
            Vec::with_capacity(req.contributions.len());
        let mut self_commitments: Option<Vec<[u8; R255_ELEMENT_LEN]>> = None;
        for item in &req.contributions {
            if item.sender_node_id == 0
                || item.sender_node_id > self.r255_max_signers
                || item.sender_node_id > 16
                || !seen_senders.insert(item.sender_node_id)
            {
                return (
                    400,
                    json!({"error": "invalid or duplicate sender_node_id in r255 pss/apply"}),
                );
            }
            if let Err(e) = self.verify_peer_r255_pss_transport_sig(
                item.sender_node_id,
                &item.sender_transport_pubkey_hex,
                item.sender_transport_pubkey_sig_hex.as_deref(),
            ) {
                return (403, json!({"error": e}));
            }
            let sender_pk = match decode_exact_hex_fixed::<PSS_TRANSPORT_PK_LEN>(
                &item.sender_transport_pubkey_hex,
                PSS_TRANSPORT_PK_LEN * 2,
                "sender_transport_pubkey_hex",
            ) {
                Ok(pk) => *pk,
                Err(msg) => return (400, json!({"error": msg})),
            };
            let sealed_raw = match BASE64.decode(item.sealed_delta_b64.trim().as_bytes()) {
                Ok(v) if v.len() == PSS_SEALED_SCALAR_LEN => v,
                _ => return (400, json!({"error": "invalid sealed_delta_b64 length"})),
            };
            let delta = match pss_open_scalar(
                &self.pss_transport_kp,
                &sender_pk,
                "r255_pss",
                "r255_oprf",
                target_epoch,
                item.sender_node_id,
                cur_node_id,
                &sealed_raw,
            ) {
                Ok(d) => *d,
                Err(_) => {
                    return (
                        400,
                        json!({"error": "failed to decrypt sealed R255 PSS delta (AAD/tag mismatch)"}),
                    );
                }
            };
            if item.commitments_hex.len() != expected_degree {
                return (
                    400,
                    json!({
                        "error": format!(
                            "commitments_hex must contain exactly {expected_degree} entries for threshold {expected_threshold}"
                        )
                    }),
                );
            }
            let mut comms = Vec::with_capacity(item.commitments_hex.len());
            for c_hex in &item.commitments_hex {
                match decode_exact_hex_fixed::<R255_ELEMENT_LEN>(
                    c_hex,
                    R255_ELEMENT_HEX_LEN,
                    "commitments_hex item",
                ) {
                    Ok(c) => comms.push(*c),
                    Err(msg) => return (400, json!({"error": msg})),
                }
            }
            if item.sender_node_id == cur_node_id {
                self_commitments = Some(comms.clone());
            }
            decoded.push((delta, comms));
        }

        if seen_senders.len() < expected_threshold as usize {
            return (
                400,
                json!({
                    "error": format!(
                        "insufficient r255 pss contributions: got {}, require at least threshold {}",
                        seen_senders.len(),
                        expected_threshold
                    )
                }),
            );
        }
        if !seen_senders.contains(&cur_node_id) {
            return (
                400,
                json!({"error": "r255 pss/apply requires this node's own contribution"}),
            );
        }
        let Some(ref cached) = guard.pending_r255_pss_proposal else {
            return (
                400,
                json!({"error": "no cached r255 pss proposal for target_epoch; call pss/propose first"}),
            );
        };
        if cached.target_epoch != target_epoch
            || cached.sender_node_id != cur_node_id
            || self_commitments.as_ref() != Some(&cached.commitments)
        {
            return (
                400,
                json!({"error": "local node r255 pss contribution does not match cached proposal commitment"}),
            );
        }

        let rotated = match cur_key.apply_pss_deltas_for_threshold(expected_threshold, &decoded) {
            Ok(k) => Arc::new(k),
            Err(e) => return (400, json!({"error": e.to_string()})),
        };
        let new_epoch = target_epoch;
        let node_id = rotated.node_id();
        let pubkey_hex = HEXLOWER.encode(rotated.public_key_bytes());
        let canary = rotated.canary_hex().to_string();
        guard.sev_snp_report = capture_monarch_sev_snp_report_for_key(Some(&rotated));
        guard.tdx_quote = if guard.sev_snp_report.is_none() {
            capture_verified_monarch_tdx_quote_for_key(Some(&rotated))
        } else {
            None
        };
        guard.r255_key = Some(rotated);
        guard.r255_pss_epoch = new_epoch;
        guard.pending_r255_pss_proposal = None;
        drop(guard);

        (
            200,
            json!({
                "ok": true,
                "node_id": node_id,
                "pss_epoch": new_epoch,
                "r255_pubkey_hex": pubkey_hex,
                "r255_canary": canary,
            }),
        )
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

    #[tokio::test]
    async fn hourly_query_budget_auto_seals_oracle_ram() {
        let cfg = MonarchBlindOracleConfig {
            r255_key: Some(Arc::new(RistrettoOracleNodeKey::from_secret_seed(
                b"budget-test-seed",
                1,
            ))),
            max_queries_per_hour: 2,
            blind_rps: 100.0,
            blind_burst: 100.0,
            ..MonarchBlindOracleConfig::default()
        };
        let state = MonarchOracleState::new(&cfg);
        let pt_hex = HEXLOWER.encode(&r255_hash_to_point("username", b"alice").compress().to_bytes());
        let make_body = || Zeroizing::new(json!({"blinded_hex": pt_hex}).to_string().into_bytes());

        assert_eq!(state.handle_eval_r255(make_body()).await.0, 200);
        assert_eq!(state.handle_eval_r255(make_body()).await.0, 200);
        let (code, resp) = state.handle_eval_r255(make_body()).await;
        assert_eq!(code, 503);
        assert_eq!(resp["error"], "monarch_auto_sealed");
        assert!(!state.is_configured());
        assert_eq!(
            state.auto_seal_reason().as_deref(),
            Some("hourly_query_budget_exceeded")
        );
    }

    #[tokio::test]
    async fn rate_limit_spike_auto_seals_oracle_ram() {
        let cfg = MonarchBlindOracleConfig {
            r255_key: Some(Arc::new(RistrettoOracleNodeKey::from_secret_seed(
                b"spike-test-seed",
                1,
            ))),
            blind_rps: 0.001,
            blind_burst: 1.0,
            autoseal_rate_limited_spike: 2,
            ..MonarchBlindOracleConfig::default()
        };
        let state = MonarchOracleState::new(&cfg);
        let pt_hex = HEXLOWER.encode(&r255_hash_to_point("username", b"bob").compress().to_bytes());
        let make_body = || Zeroizing::new(json!({"blinded_hex": pt_hex}).to_string().into_bytes());

        assert_eq!(state.handle_eval_r255(make_body()).await.0, 200);
        assert_eq!(state.handle_eval_r255(make_body()).await.0, 429);
        let (code, resp) = state.handle_eval_r255(make_body()).await;
        assert_eq!(code, 503);
        assert_eq!(resp["error"], "monarch_auto_sealed");
        assert!(!state.is_configured());
        assert_eq!(
            state.auto_seal_reason().as_deref(),
            Some("rate_limit_spike_autoseal")
        );
    }

    #[test]
    fn deadman_switch_requires_signed_heartbeat_and_seals_on_expiry() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(kp.public_key().as_ref());

        let cfg = MonarchBlindOracleConfig {
            r255_key: Some(Arc::new(RistrettoOracleNodeKey::from_secret_seed(
                b"deadman-test-seed",
                1,
            ))),
            deadman_ttl_secs: 3600,
            deadman_pubkey: Some(pubkey),
            ..MonarchBlindOracleConfig::default()
        };
        let state = MonarchOracleState::new(&cfg);

        let (code_unsigned, _) = state.handle_heartbeat(Zeroizing::new(b"{}".to_vec()), true);
        assert_eq!(code_unsigned, 400);

        let now = unix_now_secs();
        let msg = format!("elektrine-monarch-deadman-v1:{now}:1800");
        let sig_hex = HEXLOWER.encode(kp.sign(msg.as_bytes()).as_ref());
        let body = json!({
            "timestamp_unix": now,
            "ttl_secs": 1800,
            "signature_hex": sig_hex,
        })
        .to_string();
        let (code_ok, _) = state.handle_heartbeat(Zeroizing::new(body.clone().into_bytes()), false);
        assert_eq!(code_ok, 200);
        let (code_replay, _) = state.handle_heartbeat(Zeroizing::new(body.into_bytes()), false);
        assert_eq!(code_replay, 401);

        state.deadman.set_deadline_for_test(now.saturating_sub(5));
        assert!(state.check_deadman_switch());
        assert!(!state.is_configured());
        assert_eq!(
            state.auto_seal_reason().as_deref(),
            Some("deadman_switch_expired")
        );
    }

    #[test]
    fn r255_pss_handlers_refresh_2_of_3_shares_preserving_group_key() {
        let master = sample_nonzero_r255_scalar().unwrap();
        let shares = r255_shamir_split_scalar(&master, 2, &[1, 2, 3]).unwrap();
        let states: Vec<MonarchOracleState> = shares
            .iter()
            .map(|(nid, s)| {
                let cfg = MonarchBlindOracleConfig {
                    r255_key: Some(Arc::new(
                        RistrettoOracleNodeKey::from_raw_scalar_le(s, *nid).unwrap(),
                    )),
                    ..MonarchBlindOracleConfig::default()
                };
                MonarchOracleState::new(&cfg)
            })
            .collect();

        let pks_before: Vec<(u16, [u8; 32])> = states
            .iter()
            .enumerate()
            .map(|(idx, s)| {
                let hex = s.r255_pubkey_hex().unwrap();
                let bytes: [u8; 32] = HEXLOWER.decode(hex.as_bytes()).unwrap().try_into().unwrap();
                ((idx + 1) as u16, bytes)
            })
            .collect();
        let gpk_before = r255_interpolate_group_pubkey(&pks_before[..2]).unwrap();

        let mut peer_pks = serde_json::Map::new();
        let mut peer_sigs = serde_json::Map::new();
        let mut peer_identities: BTreeMap<u16, [u8; 32]> = BTreeMap::new();
        for (idx, s) in states.iter().enumerate() {
            let (st, tp) = s.handle_r255_pss_transport_pubkey();
            assert_eq!(st, 200);
            peer_pks.insert((idx + 1).to_string(), tp["transport_pubkey_hex"].clone());
            peer_sigs.insert((idx + 1).to_string(), tp["transport_pubkey_sig_hex"].clone());
            let id_bytes: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(tp["identity_pubkey_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            peer_identities.insert((idx + 1) as u16, id_bytes);
        }

        // CRIT-02: Fail closed (403) when MONARCH_PSS_PEER_IDENTITIES is empty!
        let (unpinned_code, _) = states[0].handle_r255_pss_propose(
            Zeroizing::new(
                json!({
                    "threshold": 2,
                    "max_signers": 3,
                    "peer_transport_pubkeys": peer_pks,
                    "peer_transport_pubkey_sigs": peer_sigs,
                })
                .to_string()
                .into_bytes(),
            ),
            true,
        );
        assert_eq!(unpinned_code, 403);

        // Pin real Ed25519 peer identities on all 3 nodes.
        for s in &states {
            s.set_pss_peer_identities(peer_identities.clone());
        }

        // MED-13: Proposing with mismatched threshold (3 instead of 2) MUST fail (400).
        let (bad_t_code, _) = states[0].handle_r255_pss_propose(
            Zeroizing::new(
                json!({
                    "threshold": 3,
                    "max_signers": 3,
                    "peer_transport_pubkeys": peer_pks,
                    "peer_transport_pubkey_sigs": peer_sigs,
                })
                .to_string()
                .into_bytes(),
            ),
            true,
        );
        assert_eq!(bad_t_code, 400);

        let proposals: Vec<JsonValue> = states
            .iter()
            .map(|s| {
                let (code, val) = s.handle_r255_pss_propose(
                    Zeroizing::new(
                        json!({
                            "threshold": 2,
                            "max_signers": 3,
                            "peer_transport_pubkeys": peer_pks,
                            "peer_transport_pubkey_sigs": peer_sigs,
                        })
                        .to_string()
                        .into_bytes(),
                    ),
                    true,
                );
                assert_eq!(code, 200);
                assert!(val.get("deltas").is_none());
                assert!(val.get("sealed_deltas").is_some());
                val
            })
            .collect();

        // MED-13: Applying a degree-2 (threshold-3) contribution to a threshold-2 node MUST fail (400).
        {
            let inflated = r255_pss_generate_contribution(1, 3, 3).unwrap();
            let recv_pk: [u8; 32] = HEXLOWER
                .decode(states[0].r255_pss_transport_pubkey_hex().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            let sealed_inflated = pss_seal_scalar(
                &states[0].pss_transport_kp,
                &recv_pk,
                "r255_pss",
                "r255_oprf",
                2,
                1,
                1,
                &inflated.deltas[0].1,
            )
            .unwrap();
            let inflated_comms: Vec<String> = inflated
                .commitments
                .iter()
                .map(|c| HEXLOWER.encode(c))
                .collect();
            let bad_apply = json!({
                "expected_epoch": 1,
                "contributions": [{
                    "sender_node_id": 1,
                    "sender_transport_pubkey_hex": states[0].r255_pss_transport_pubkey_hex(),
                    "sender_transport_pubkey_sig_hex": states[0].r255_pss_transport_pubkey_sig_hex(),
                    "sealed_delta_b64": BASE64.encode(&sealed_inflated),
                    "commitments_hex": inflated_comms,
                }]
            })
            .to_string();
            let (bad_deg_code, _) =
                states[0].handle_r255_pss_apply(Zeroizing::new(bad_apply.into_bytes()), true);
            assert_eq!(bad_deg_code, 400);
        }

        let mut pks_after = Vec::new();
        for (idx, s) in states.iter().enumerate() {
            let nid = (idx + 1) as u16;
            let contribs: Vec<JsonValue> = proposals
                .iter()
                .map(|p| {
                    json!({
                        "sender_node_id": p["sender_node_id"],
                        "sender_transport_pubkey_hex": p["sender_transport_pubkey_hex"],
                        "sender_transport_pubkey_sig_hex": p["sender_transport_pubkey_sig_hex"],
                        "sealed_delta_b64": p["sealed_deltas"][nid.to_string()].as_str().unwrap(),
                        "commitments_hex": p["commitments_hex"],
                    })
                })
                .collect();
            let req = json!({
                "expected_epoch": 1,
                "contributions": contribs,
            })
            .to_string();
            let (code, resp) = s.handle_r255_pss_apply(Zeroizing::new(req.into_bytes()), true);
            assert_eq!(code, 200);
            assert_eq!(resp["pss_epoch"], 2);
            let hex = resp["r255_pubkey_hex"].as_str().unwrap();
            let bytes: [u8; 32] = HEXLOWER.decode(hex.as_bytes()).unwrap().try_into().unwrap();
            assert_ne!(bytes, pks_before[idx].1);
            pks_after.push((nid, bytes));
        }

        assert_eq!(
            r255_interpolate_group_pubkey(&[pks_after[0], pks_after[1]]).unwrap(),
            gpk_before
        );
        assert_eq!(
            r255_interpolate_group_pubkey(&[pks_after[0], pks_after[2]]).unwrap(),
            gpk_before
        );
        assert_eq!(
            r255_interpolate_group_pubkey(&[pks_after[1], pks_after[2]]).unwrap(),
            gpk_before
        );
    }

    #[test]
    fn tdx_quote_verification_fails_closed_on_unverified_or_unpinned_static_quotes() {
        let pub_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mrtd = [0xABu8; 48];
        // Build a minimal structurally valid v4 quote WITHOUT real PCK chain / signatures.
        let mut fake = vec![0u8; TDX_MIN_QUOTE_LEN + 8];
        fake[0..2].copy_from_slice(&TDX_QUOTE_VERSION_V4.to_le_bytes());
        fake[2..4].copy_from_slice(&TDX_ATT_KEY_ECDSA_P256.to_le_bytes());
        fake[4..8].copy_from_slice(&TDX_TEE_TYPE.to_le_bytes());
        fake[12..28].copy_from_slice(&INTEL_QE_VENDOR_ID);
        fake[TDX_HEADER_LEN + 136..TDX_HEADER_LEN + 184].copy_from_slice(&mrtd);
        fake[TDX_HEADER_LEN + 520..TDX_HEADER_LEN + 584]
            .copy_from_slice(&monarch_sev_snp_report_data(pub_hex));
        fake[632..636].copy_from_slice(&((128 + 8) as u32).to_le_bytes());
        let fake_b64 = BASE64.encode(&fake);

        // Fails closed on empty MRTD pins.
        assert!(verify_monarch_tdx_quote_b64(&fake_b64, pub_hex, &[], None, None).is_err());
        // Fails closed even with matching MRTD pin because QE cert data & PCK chain are forged.
        assert!(verify_monarch_tdx_quote_b64(&fake_b64, pub_hex, &[mrtd], None, None).is_err());
        // Also fails closed on invalid base64.
        assert!(verify_monarch_tdx_quote_b64("!!!not-b64!!!", pub_hex, &[mrtd], None, None).is_err());
    }

    #[test]
    fn h12_r255_pss_enforces_quorum_self_contribution_and_stateful_propose() {
        let ceremony = generate_monarch_r255_ceremony(3, 2).expect("ceremony");
        let states: Vec<MonarchOracleState> = ceremony
            .node_tokens
            .iter()
            .map(|(_, tok)| {
                let parsed = parse_monarch_share_token(tok).expect("parse token");
                let cfg = MonarchBlindOracleConfig {
                    r255_key: parsed.r255_key,
                    alias_siv_key: parsed.alias_siv_key,
                    r255_threshold: 2,
                    r255_max_signers: 3,
                    ..Default::default()
                };
                MonarchOracleState::new(&cfg)
            })
            .collect();

        let mut peer_pks = serde_json::Map::new();
        let mut peer_sigs = serde_json::Map::new();
        let mut peer_identities: BTreeMap<u16, [u8; 32]> = BTreeMap::new();
        for (idx, s) in states.iter().enumerate() {
            let (_, tp) = s.handle_r255_pss_transport_pubkey();
            peer_pks.insert((idx + 1).to_string(), tp["transport_pubkey_hex"].clone());
            peer_sigs.insert((idx + 1).to_string(), tp["transport_pubkey_sig_hex"].clone());
            let id_bytes: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(tp["identity_pubkey_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            peer_identities.insert((idx + 1) as u16, id_bytes);
        }
        for s in &states {
            s.set_pss_peer_identities(peer_identities.clone());
        }

        let propose_one = |s: &MonarchOracleState| {
            let req = json!({
                "threshold": 2,
                "max_signers": 3,
                "peer_transport_pubkeys": peer_pks,
                "peer_transport_pubkey_sigs": peer_sigs,
            })
            .to_string();
            s.handle_r255_pss_propose(Zeroizing::new(req.into_bytes()), true)
        };

        let (c1, p1_a) = propose_one(&states[0]);
        assert_eq!(c1, 200);
        // Retrying propose for same target_epoch returns identical commitment & sealed_deltas.
        let (c1_retry, p1_b) = propose_one(&states[0]);
        assert_eq!(c1_retry, 200);
        assert_eq!(p1_a["commitments_hex"], p1_b["commitments_hex"]);
        assert_eq!(p1_a["sealed_deltas"], p1_b["sealed_deltas"]);

        let (c2, p2) = propose_one(&states[1]);
        assert_eq!(c2, 200);

        let make_contrib = |p: &JsonValue, recv_id: &str| {
            json!({
                "sender_node_id": p["sender_node_id"],
                "sender_transport_pubkey_hex": p["sender_transport_pubkey_hex"],
                "sender_transport_pubkey_sig_hex": p["sender_transport_pubkey_sig_hex"],
                "sealed_delta_b64": p["sealed_deltas"][recv_id],
                "commitments_hex": p["commitments_hex"],
            })
        };

        // 1. Fewer than threshold (< 2) contributions MUST fail (400).
        let under_quorum = json!({
            "expected_epoch": 1,
            "contributions": [make_contrib(&p1_a, "1")],
        })
        .to_string();
        assert_eq!(
            states[0]
                .handle_r255_pss_apply(Zeroizing::new(under_quorum.into_bytes()), true)
                .0,
            400
        );

        // 2. Missing self-contribution (nodes 1 & 2 applied on node 3) MUST fail (400).
        let missing_self = json!({
            "expected_epoch": 1,
            "contributions": [make_contrib(&p1_a, "3"), make_contrib(&p2, "3")],
        })
        .to_string();
        assert_eq!(
            states[2]
                .handle_r255_pss_apply(Zeroizing::new(missing_self.into_bytes()), true)
                .0,
            400
        );

        // 3. Forged self-contribution (different commitment than cached proposal) MUST fail (400).
        let rogue = r255_pss_generate_contribution(1, 2, 3).unwrap();
        let recv_pk: [u8; 32] = HEXLOWER
            .decode(states[0].r255_pss_transport_pubkey_hex().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let rogue_sealed = pss_seal_scalar(
            &states[0].pss_transport_kp,
            &recv_pk,
            "r255_pss",
            "r255_oprf",
            2,
            1,
            1,
            &rogue.deltas[0].1,
        )
        .unwrap();
        let rogue_comms: Vec<String> = rogue.commitments.iter().map(|c| HEXLOWER.encode(c)).collect();
        let forged_self = json!({
            "expected_epoch": 1,
            "contributions": [
                {
                    "sender_node_id": 1,
                    "sender_transport_pubkey_hex": states[0].r255_pss_transport_pubkey_hex(),
                    "sender_transport_pubkey_sig_hex": states[0].r255_pss_transport_pubkey_sig_hex(),
                    "sealed_delta_b64": BASE64.encode(&rogue_sealed),
                    "commitments_hex": rogue_comms,
                },
                make_contrib(&p2, "1"),
            ],
        })
        .to_string();
        assert_eq!(
            states[0]
                .handle_r255_pss_apply(Zeroizing::new(forged_self.into_bytes()), true)
                .0,
            400
        );

        // 4. Valid apply with >= threshold including matching self-contribution succeeds.
        let valid_apply = json!({
            "expected_epoch": 1,
            "contributions": [make_contrib(&p1_a, "1"), make_contrib(&p2, "1")],
        })
        .to_string();
        let (ok_code, ok_resp) =
            states[0].handle_r255_pss_apply(Zeroizing::new(valid_apply.into_bytes()), true);
        assert_eq!(ok_code, 200);
        assert_eq!(ok_resp["pss_epoch"], 2);

        // 5. After epoch advances, calling propose generates a new proposal for target_epoch=3.
        let (c_next, p1_next) = propose_one(&states[0]);
        assert_eq!(c_next, 200);
        assert_eq!(p1_next["target_epoch"], 3);
        assert_ne!(p1_next["commitments_hex"], p1_a["commitments_hex"]);
    }
}
