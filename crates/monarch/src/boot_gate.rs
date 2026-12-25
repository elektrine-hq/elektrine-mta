//! Monarch-Gated Boot (Operator-Gated UKI Unseal + CHIP_ID Pinning + Unexpected Reboot Quarantine).
//!
//! Security model:
//! - Every Measured Boot UKI (`edge`, `mx`, `monarch`, `maid`) splits its `ELKRAW01`
//!   disk unseal key into two halves:
//!     1. Half 1 derived locally from the AMD SEV-SNP CPU (`SNP_GET_DERIVED_KEY`).
//!     2. Half 2 held exclusively in Monarch locked RAM (never stored on the target UKI's disk).
//! - When a node boots, it generates a fresh RAM-only ephemeral Ed25519 `boot_pubkey`
//!   and an ephemeral X25519 keypair, and calls `POST /api/v1/boot-gate/unseal`.
//! - Monarch releases Half 2 (encrypted end-to-end to the booting enclave's X25519 pubkey)
//!   ONLY if:
//!     1. A cryptographically verified AMD SEV-SNP attestation report is provided (verified
//!        against an admin-pinned VCEK public key or a full AMD ARK -> ASK -> VCEK X.509
//!        chain pinned to AMD's official Milan/Genoa/Turin ARK root fingerprints with HWID
//!        matching `report[416..480]`), unless explicitly disabled in dev/observe mode.
//!     2. A fresh, single-use, operator-signed Ed25519 Boot Ticket (TTL <= 600s) is present.
//!     3. The node's reported SEV-SNP `chip_id_hex` matches the pinned `CHIP_ID` (if pinned).
//!     4. The node's `measurement_hex` matches the Boot Ticket's expected measurement.
//! - Any unexpected reboot (no valid Boot Ticket, replayed ticket, `CHIP_ID` mismatch,
//!   or authenticated heartbeat boot-key swap) IMMEDIATELY quarantines the node, returns HTTP 403
//!   with `"action": "halt"`, and records a quarantine reason for DNS/transparency eviction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    FrostDkgTransportKeypair, frost_dkg_seal_share, verify_ed25519_strict_bytes, zeroize_with_fence,
};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_FIXED,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
    UnparsedPublicKey, VerificationAlgorithm,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_BOOT_GATE_NODES: usize = 64;
pub const MAX_BOOT_TICKET_TTL_SECS: u64 = 600;
pub const MAX_USED_TICKET_NONCES: usize = 4_096;
pub const MAX_BOOT_LOG_ENTRIES: usize = 512;
pub const HEARTBEAT_MAX_SKEW_SECS: u64 = 120;
pub const REQUESTER_AUTH_MAX_SKEW_SECS: u64 = 60;
pub const DEFAULT_HEARTBEAT_TTL_SECS: u64 = 180;

/// Official AMD SEV-SNP Root Key (ARK) DER SHA-256 fingerprints published at
/// `https://kdsintf.amd.com/vcek/v1/{Milan,Genoa,Turin}/cert_chain`.
const AMD_ARK_SHA256_MILAN: &str =
    "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd";
const AMD_ARK_SHA256_GENOA: &str =
    "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1";
const AMD_ARK_SHA256_TURIN: &str =
    "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a";

// ASN.1 DER encoded OID values (without 0x06 tag or length).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_MGF1: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_SECP256R1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
/// AMD SEV-SNP VCEK X.509 extension OIDs (`1.3.6.1.4.1.3704.1.*`).
const OID_AMD_VCEK_PRODUCT_NAME: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x9C, 0x78, 0x01, 0x02];
const OID_AMD_VCEK_BL_SPL: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x9C, 0x78, 0x01, 0x03, 0x01];
const OID_AMD_VCEK_TEE_SPL: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x9C, 0x78, 0x01, 0x03, 0x02];
const OID_AMD_VCEK_SNP_SPL: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x9C, 0x78, 0x01, 0x03, 0x03];
const OID_AMD_VCEK_UCODE_SPL: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x9C, 0x78, 0x01, 0x03, 0x08];
const OID_AMD_VCEK_FMC_SPL: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x9C, 0x78, 0x01, 0x03, 0x09];
const OID_AMD_VCEK_HWID: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x9C, 0x78, 0x01, 0x04];

/// AMD SEV-SNP ATTESTATION_REPORT TCB & CPUID offsets (ABI spec, 1184 bytes).
const REPORT_CURRENT_TCB_OFFSET: usize = 56;
const REPORT_REPORTED_TCB_OFFSET: usize = 384;
const REPORT_CPUID_FAM_ID_OFFSET: usize = 392;
const REPORT_CPUID_MOD_ID_OFFSET: usize = 393;
const REPORT_COMMITTED_TCB_OFFSET: usize = 480;
const REPORT_LAUNCH_TCB_OFFSET: usize = 496;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SevSnpGeneration {
    Milan,
    Genoa,
    Turin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SevSnpTcb {
    pub fmc_spl: u8,
    pub bl_spl: u8,
    pub tee_spl: u8,
    pub snp_spl: u8,
    pub ucode_spl: u8,
}

impl SevSnpTcb {
    fn from_slice(slice: &[u8], generation: SevSnpGeneration) -> Self {
        match generation {
            SevSnpGeneration::Turin => Self {
                fmc_spl: slice[0],
                bl_spl: slice[1],
                tee_spl: slice[2],
                snp_spl: slice[3],
                ucode_spl: slice[7],
            },
            SevSnpGeneration::Milan | SevSnpGeneration::Genoa => Self {
                fmc_spl: 0,
                bl_spl: slice[0],
                tee_spl: slice[1],
                snp_spl: slice[6],
                ucode_spl: slice[7],
            },
        }
    }

    fn meets_floor(
        self,
        floor: SevSnpTcb,
        generation: SevSnpGeneration,
        snp_override: Option<u8>,
    ) -> bool {
        let min_snp = snp_override.unwrap_or(floor.snp_spl);
        let fmc_ok = match generation {
            SevSnpGeneration::Turin => self.fmc_spl >= floor.fmc_spl,
            SevSnpGeneration::Milan | SevSnpGeneration::Genoa => true,
        };
        fmc_ok
            && self.bl_spl >= floor.bl_spl
            && self.tee_spl >= floor.tee_spl
            && self.snp_spl >= min_snp
            && self.ucode_spl >= floor.ucode_spl
    }
}

/// Minimum safe SEV-SNP TCB floors per AMD EPYC generation (CVE-2024-56161 safe baselines).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SevSnpTcbFloors {
    pub milan: SevSnpTcb,
    pub genoa: SevSnpTcb,
    pub turin: SevSnpTcb,
}

impl Default for SevSnpTcbFloors {
    fn default() -> Self {
        Self {
            milan: SevSnpTcb {
                fmc_spl: 0,
                bl_spl: 4,
                tee_spl: 0,
                snp_spl: 24,
                ucode_spl: 213,
            },
            genoa: SevSnpTcb {
                fmc_spl: 0,
                bl_spl: 10,
                tee_spl: 0,
                snp_spl: 24,
                ucode_spl: 84,
            },
            turin: SevSnpTcb {
                fmc_spl: 0,
                bl_spl: 4,
                tee_spl: 0,
                snp_spl: 4,
                ucode_spl: 16,
            },
        }
    }
}

impl SevSnpTcbFloors {
    fn from_env() -> Self {
        let mut floors = Self::default();
        if let Some(parsed) = parse_tcb_floor_env("MONARCH_BOOT_GATE_MIN_TCB_MILAN", false) {
            floors.milan = parsed;
        }
        if let Some(parsed) = parse_tcb_floor_env("MONARCH_BOOT_GATE_MIN_TCB_GENOA", false) {
            floors.genoa = parsed;
        }
        if let Some(parsed) = parse_tcb_floor_env("MONARCH_BOOT_GATE_MIN_TCB_TURIN", true) {
            floors.turin = parsed;
        }
        floors
    }

    fn for_generation(self, generation: SevSnpGeneration) -> SevSnpTcb {
        match generation {
            SevSnpGeneration::Milan => self.milan,
            SevSnpGeneration::Genoa => self.genoa,
            SevSnpGeneration::Turin => self.turin,
        }
    }
}

fn parse_tcb_floor_env(name: &str, allow_fmc: bool) -> Option<SevSnpTcb> {
    let raw = std::env::var(name).ok()?;
    let parts: Vec<u8> = raw
        .trim()
        .split(':')
        .map(|p| p.trim().parse::<u8>().ok())
        .collect::<Option<Vec<u8>>>()?;
    let tcb = match (allow_fmc, parts.as_slice()) {
        (true, [fmc, bl, tee, snp, ucode]) => SevSnpTcb {
            fmc_spl: *fmc,
            bl_spl: *bl,
            tee_spl: *tee,
            snp_spl: *snp,
            ucode_spl: *ucode,
        },
        (_, [bl, tee, snp, ucode]) => SevSnpTcb {
            fmc_spl: 0,
            bl_spl: *bl,
            tee_spl: *tee,
            snp_spl: *snp,
            ucode_spl: *ucode,
        },
        _ => return None,
    };
    // Refuse all-zero override so env config can never silently disable CVE-2024-56161 floors.
    if tcb.bl_spl == 0 && tcb.snp_spl == 0 && tcb.ucode_spl == 0 {
        return None;
    }
    Some(tcb)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootGateEnforcementMode {
    /// Logs unplanned reboots into the Boot Transparency Log and warns,
    /// without halting or quarantining the node (safe default to prevent accidental lockouts).
    Observe,
    /// Strictly quarantines and halts any node that reboots without a valid single-use
    /// operator-signed Boot Ticket or with a mismatched SEV-SNP CHIP_ID.
    Enforce,
}

impl BootGateEnforcementMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }
}

/// Append-only, hash-chained Boot Transparency Log entry ("CT for server reboots").
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootTransparencyEntry {
    pub seq: u64,
    pub event: String,
    pub node_id: String,
    pub measurement_hex: String,
    pub chip_id_sha256_hex: String,
    pub boot_pubkey_hex: String,
    pub reason: String,
    pub timestamp_unix: u64,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BootGateNodeRecord {
    node_id: String,
    pinned_chip_id_hex: Option<String>,
    #[serde(default)]
    pinned_vcek_pubkey_sec1_b64: Option<String>,
    #[serde(default)]
    node_api_key_sha256_hex: Option<String>,
    active_boot_pubkey_hex: Option<String>,
    expected_measurement_hex: Option<String>,
    #[serde(skip)]
    unseal_half: Option<Zeroizing<[u8; 32]>>,
    last_heartbeat_unix: Option<u64>,
    last_authorized_boot_unix: Option<u64>,
    quarantined: bool,
    quarantine_reason: Option<String>,
    quarantined_at_unix: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedBootGateState {
    nodes: BTreeMap<String, BootGateNodeRecord>,
    #[serde(default)]
    used_nonces: Vec<String>,
    #[serde(default)]
    used_nonces_exp: BTreeMap<String, u64>,
    #[serde(default)]
    boot_log: Vec<BootTransparencyEntry>,
    #[serde(default)]
    next_boot_log_seq: u64,
}

struct BootGateInner {
    nodes: BTreeMap<String, BootGateNodeRecord>,
    used_nonces: BTreeMap<String, u64>,
    boot_log: Vec<BootTransparencyEntry>,
    next_boot_log_seq: u64,
}

pub struct MonarchBootGateState {
    operator_pubkey: Option<[u8; 32]>,
    state_file: Option<PathBuf>,
    enforcement_mode: BootGateEnforcementMode,
    require_sev_report: bool,
    heartbeat_ttl_secs: u64,
    trusted_ark_sha256: BTreeSet<[u8; 32]>,
    tcb_floors: SevSnpTcbFloors,
    inner: Mutex<BootGateInner>,
}

impl Default for MonarchBootGateState {
    fn default() -> Self {
        Self::from_env()
    }
}

fn default_trusted_amd_ark_sha256() -> BTreeSet<[u8; 32]> {
    let mut set = BTreeSet::new();
    for hex in [
        AMD_ARK_SHA256_MILAN,
        AMD_ARK_SHA256_GENOA,
        AMD_ARK_SHA256_TURIN,
    ] {
        if let Ok(fp) = decode_fixed_hex::<32>(hex) {
            set.insert(fp);
        }
    }
    set
}

fn parse_optional_bool_env(name: &str) -> Option<bool> {
    let raw = std::env::var(name).ok()?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

impl MonarchBootGateState {
    pub fn from_env() -> Self {
        let operator_pubkey = std::env::var("MONARCH_BOOT_GATE_OPERATOR_PUBKEY_HEX")
            .ok()
            .and_then(|raw| decode_fixed_hex::<32>(&raw).ok());
        let state_file = std::env::var("MONARCH_BOOT_GATE_STATE_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let mode = match std::env::var("MONARCH_BOOT_GATE_ENFORCEMENT_MODE")
            .unwrap_or_else(|_| "enforce".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "observe" | "audit" => BootGateEnforcementMode::Observe,
            _ => BootGateEnforcementMode::Enforce,
        };
        let require_sev_report =
            parse_optional_bool_env("MONARCH_BOOT_GATE_REQUIRE_SEV_REPORT").unwrap_or(true);
        let heartbeat_ttl_secs = std::env::var("MONARCH_BOOT_GATE_HEARTBEAT_TTL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_HEARTBEAT_TTL_SECS);
        let mut trusted_ark_sha256 = default_trusted_amd_ark_sha256();
        if let Ok(extra) = std::env::var("MONARCH_BOOT_GATE_EXTRA_ARK_SHA256_HEX") {
            for part in extra.split(',') {
                if let Ok(fp) = decode_fixed_hex::<32>(part) {
                    trusted_ark_sha256.insert(fp);
                }
            }
        }
        Self::new_with_config(
            operator_pubkey,
            state_file,
            mode,
            require_sev_report,
            heartbeat_ttl_secs,
            trusted_ark_sha256,
            SevSnpTcbFloors::from_env(),
        )
    }

    pub fn new(operator_pubkey: Option<[u8; 32]>, state_file: Option<PathBuf>) -> Self {
        Self::new_with_mode(
            operator_pubkey,
            state_file,
            BootGateEnforcementMode::Enforce,
        )
    }

    pub fn new_with_mode(
        operator_pubkey: Option<[u8; 32]>,
        state_file: Option<PathBuf>,
        enforcement_mode: BootGateEnforcementMode,
    ) -> Self {
        let require_sev_report =
            parse_optional_bool_env("MONARCH_BOOT_GATE_REQUIRE_SEV_REPORT").unwrap_or(true);
        Self::new_with_config(
            operator_pubkey,
            state_file,
            enforcement_mode,
            require_sev_report,
            DEFAULT_HEARTBEAT_TTL_SECS,
            default_trusted_amd_ark_sha256(),
            SevSnpTcbFloors::from_env(),
        )
    }

    fn new_with_config(
        operator_pubkey: Option<[u8; 32]>,
        state_file: Option<PathBuf>,
        enforcement_mode: BootGateEnforcementMode,
        require_sev_report: bool,
        heartbeat_ttl_secs: u64,
        trusted_ark_sha256: BTreeSet<[u8; 32]>,
        tcb_floors: SevSnpTcbFloors,
    ) -> Self {
        let persisted: PersistedBootGateState = state_file
            .as_ref()
            .and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut used_nonces = persisted.used_nonces_exp;
        let legacy_exp = unix_now_secs().saturating_add(MAX_BOOT_TICKET_TTL_SECS);
        for legacy in persisted.used_nonces {
            used_nonces.entry(legacy).or_insert(legacy_exp);
        }
        let next_boot_log_seq = persisted
            .next_boot_log_seq
            .max(persisted.boot_log.last().map(|e| e.seq).unwrap_or(0));
        Self {
            operator_pubkey,
            state_file,
            enforcement_mode,
            require_sev_report,
            heartbeat_ttl_secs,
            trusted_ark_sha256,
            tcb_floors,
            inner: Mutex::new(BootGateInner {
                nodes: persisted.nodes,
                used_nonces,
                boot_log: persisted.boot_log,
                next_boot_log_seq,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_require_sev_report(mut self, require: bool) -> Self {
        self.require_sev_report = require;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_extra_trusted_ark_sha256(mut self, fp: [u8; 32]) -> Self {
        self.trusted_ark_sha256.insert(fp);
        self
    }

    #[cfg(test)]
    pub(crate) fn set_node_last_heartbeat_for_test(&self, node_id: &str, ts: Option<u64>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = inner.nodes.get_mut(node_id) {
            entry.last_heartbeat_unix = ts;
        }
    }

    fn persist(&self, inner: &BootGateInner) {
        if let Some(ref path) = self.state_file {
            let payload = PersistedBootGateState {
                nodes: inner.nodes.clone(),
                used_nonces: Vec::new(),
                used_nonces_exp: inner.used_nonces.clone(),
                boot_log: inner.boot_log.clone(),
                next_boot_log_seq: inner.next_boot_log_seq,
            };
            if let Ok(bytes) = serde_json::to_vec(&payload) {
                let tmp = path.with_extension("tmp");
                if fs::write(&tmp, &bytes).is_ok() {
                    let _ = fs::rename(&tmp, path);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compute_boot_log_entry_hash(
        seq: u64,
        prev_hash_hex: &str,
        event: &str,
        node_id: &str,
        measurement_hex: &str,
        chip_id_sha256_hex: &str,
        boot_pubkey_hex: &str,
        reason: &str,
        timestamp_unix: u64,
    ) -> String {
        let canonical = format!(
            "elektrine-boot-log-v1\n{seq}\n{prev_hash_hex}\n{event}\n{node_id}\n{measurement_hex}\n{chip_id_sha256_hex}\n{boot_pubkey_hex}\n{reason}\n{timestamp_unix}\n"
        );
        HEXLOWER.encode(&Sha256::digest(canonical.as_bytes()))
    }

    #[allow(clippy::too_many_arguments)]
    fn append_boot_log(
        inner: &mut BootGateInner,
        event: &str,
        node_id: &str,
        measurement_hex: &str,
        chip_id_bytes: &[u8; 64],
        boot_pubkey_hex: &str,
        reason: &str,
        timestamp_unix: u64,
    ) -> BootTransparencyEntry {
        let prev_hash_hex = inner
            .boot_log
            .last()
            .map(|e| e.entry_hash_hex.clone())
            .unwrap_or_else(|| "0".repeat(64));
        inner.next_boot_log_seq = inner.next_boot_log_seq.saturating_add(1);
        let seq = inner.next_boot_log_seq;
        let chip_id_sha256_hex = HEXLOWER.encode(&Sha256::digest(chip_id_bytes));
        let clean_reason: String = reason
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | ' '))
            .take(96)
            .collect();
        let entry_hash_hex = Self::compute_boot_log_entry_hash(
            seq,
            &prev_hash_hex,
            event,
            node_id,
            measurement_hex,
            &chip_id_sha256_hex,
            boot_pubkey_hex,
            &clean_reason,
            timestamp_unix,
        );
        let entry = BootTransparencyEntry {
            seq,
            event: event.to_string(),
            node_id: node_id.to_string(),
            measurement_hex: measurement_hex.to_string(),
            chip_id_sha256_hex,
            boot_pubkey_hex: boot_pubkey_hex.to_string(),
            reason: clean_reason,
            timestamp_unix,
            prev_hash_hex,
            entry_hash_hex,
        };
        if inner.boot_log.len() >= MAX_BOOT_LOG_ENTRIES {
            inner.boot_log.remove(0);
        }
        inner.boot_log.push(entry.clone());
        entry
    }

    /// Canonical operator boot-ticket preimage signed by the offline Ed25519 operator key.
    pub fn canonical_boot_ticket_payload(
        node_id: &str,
        measurement_hex: &str,
        chip_id_hex: &str,
        nonce_hex: &str,
        expires_at: u64,
    ) -> String {
        format!(
            "elektrine-monarch-boot-ticket-v1\nnode_id={}\nmeasurement={}\nchip_id={}\nnonce={}\nexpires_at={}\n",
            node_id.trim(),
            measurement_hex.trim().to_ascii_lowercase(),
            chip_id_hex.trim().to_ascii_lowercase(),
            nonce_hex.trim().to_ascii_lowercase(),
            expires_at,
        )
    }

    /// Canonical heartbeat preimage signed by the UKI's RAM-only ephemeral boot key.
    pub fn canonical_heartbeat_payload(
        node_id: &str,
        timestamp: u64,
        epoch_beacon: &str,
    ) -> String {
        format!(
            "elektrine-boot-hb-v1:{}:{}:{}",
            node_id.trim(),
            timestamp,
            epoch_beacon.trim()
        )
    }

    /// Canonical domain-separated requester-authentication payload signed by a booting
    /// UKI's RAM-only ephemeral Ed25519 boot key (`active_boot_pubkey_hex`) to authenticate
    /// Threshold-TLS signing requests to Monarch.
    pub fn canonical_requester_auth_payload(
        purpose: &str,
        node_id: &str,
        timestamp: u64,
        context_digest_hex: &str,
    ) -> String {
        format!(
            "elektrine-boot-gate-req-v1:{}:{}:{}:{}",
            purpose.trim(),
            node_id.trim(),
            timestamp,
            context_digest_hex.trim().to_ascii_lowercase(),
        )
    }

    /// Verifies that a Threshold-TLS signing request comes from an active, registered,
    /// non-quarantined UKI holding its registered `active_boot_pubkey_hex` with a fresh
    /// heartbeat and fresh Ed25519 signature over `canonical_requester_auth_payload`, OR
    /// from an authenticated admin control peer (`peer_is_control`).
    pub fn verify_threshold_tls_requester(
        &self,
        purpose: &str,
        requester_node_id: Option<&str>,
        requester_ts: Option<u64>,
        requester_sig_hex: Option<&str>,
        context_digest_hex: &str,
        peer_is_control: bool,
    ) -> Result<Option<String>, (u16, JsonValue)> {
        let req_node = requester_node_id.map(str::trim).filter(|s| !s.is_empty());

        if peer_is_control {
            if let Some(node_id) = req_node
                && self.is_node_quarantined(node_id)
            {
                return Err((
                    403,
                    json!({
                        "error": "threshold TLS signing denied: requester node is quarantined by Monarch boot-gate",
                        "node_id": node_id,
                        "reason": self.quarantine_reason(node_id),
                    }),
                ));
            }
            return Ok(req_node.map(str::to_string));
        }

        if !self.enforces_registered_nodes() {
            if let Some(node_id) = req_node
                && self.is_node_quarantined(node_id)
            {
                return Err((
                    403,
                    json!({
                        "error": "threshold TLS signing denied: requester node is quarantined by Monarch boot-gate",
                        "node_id": node_id,
                        "reason": self.quarantine_reason(node_id),
                    }),
                ));
            }
            return Ok(req_node.map(str::to_string));
        }

        let Some(node_id) = req_node else {
            return Err((
                403,
                json!({
                    "error": "threshold TLS signing requires authenticated requester_node_id when Monarch boot-gate is enforcing",
                }),
            ));
        };

        let now = unix_now_secs();
        let active_pk = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = inner.nodes.get(node_id) else {
                return Err((
                    403,
                    json!({
                        "error": "threshold TLS signing denied: requester node is not registered in Monarch boot-gate",
                        "node_id": node_id,
                    }),
                ));
            };
            if entry.quarantined {
                return Err((
                    403,
                    json!({
                        "error": "threshold TLS signing denied: requester node is quarantined by Monarch boot-gate",
                        "node_id": node_id,
                        "reason": entry.quarantine_reason,
                    }),
                ));
            }
            let Some(ref pk_hex) = entry.active_boot_pubkey_hex else {
                return Err((
                    403,
                    json!({
                        "error": "threshold TLS signing denied: requester node has no active boot-gate key",
                        "node_id": node_id,
                    }),
                ));
            };
            let Ok(pk_bytes) = decode_fixed_hex::<32>(pk_hex) else {
                return Err((
                    403,
                    json!({
                        "error": "threshold TLS signing denied: invalid registered boot-gate key",
                        "node_id": node_id,
                    }),
                ));
            };
            match entry.last_heartbeat_unix {
                Some(last_hb) if now.saturating_sub(last_hb) <= self.heartbeat_ttl_secs => {}
                _ => {
                    return Err((
                        403,
                        json!({
                            "error": "threshold TLS signing denied: requester node boot-gate heartbeat is missing or stale",
                            "node_id": node_id,
                        }),
                    ));
                }
            }
            pk_bytes
        };

        let Some(ts) = requester_ts else {
            return Err((
                403,
                json!({
                    "error": "threshold TLS signing requires requester_ts when Monarch boot-gate is enforcing",
                    "node_id": node_id,
                }),
            ));
        };
        if now.abs_diff(ts) > REQUESTER_AUTH_MAX_SKEW_SECS {
            return Err((
                403,
                json!({
                    "error": "threshold TLS signing denied: requester_ts skew exceeds 60s",
                    "node_id": node_id,
                }),
            ));
        }

        let Some(sig_hex) = requester_sig_hex.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err((
                403,
                json!({
                    "error": "threshold TLS signing requires requester_sig_hex when Monarch boot-gate is enforcing",
                    "node_id": node_id,
                }),
            ));
        };
        let Ok(sig_bytes) = decode_fixed_hex::<64>(sig_hex) else {
            return Err((
                403,
                json!({
                    "error": "threshold TLS signing denied: invalid requester_sig_hex encoding",
                    "node_id": node_id,
                }),
            ));
        };
        let canonical =
            Self::canonical_requester_auth_payload(purpose, node_id, ts, context_digest_hex);
        if verify_ed25519_strict_bytes(&active_pk, canonical.as_bytes(), &sig_bytes).is_err() {
            return Err((
                403,
                json!({
                    "error": "threshold TLS signing denied: invalid requester boot-key signature",
                    "node_id": node_id,
                }),
            ));
        }

        Ok(Some(node_id.to_string()))
    }

    /// Re-verifies that a session-bound requester node is still registered, non-quarantined,
    /// holds an active boot key, and has a fresh heartbeat (used on multi-round r4/r5 checks).
    pub fn check_node_active_and_not_quarantined(
        &self,
        node_id: &str,
    ) -> Result<(), (u16, JsonValue)> {
        let clean = node_id.trim();
        let now = unix_now_secs();
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = inner.nodes.get(clean) else {
            if !self.enforces_registered_nodes_locked(&inner) {
                return Ok(());
            }
            return Err((
                403,
                json!({
                    "error": "threshold TLS signing denied: requester node is not registered in Monarch boot-gate",
                    "node_id": clean,
                }),
            ));
        };
        if entry.quarantined {
            return Err((
                403,
                json!({
                    "error": "threshold TLS signing denied: requester node is quarantined by Monarch boot-gate",
                    "node_id": clean,
                    "reason": entry.quarantine_reason,
                }),
            ));
        }
        if self.enforces_registered_nodes_locked(&inner) {
            if entry.active_boot_pubkey_hex.is_none() {
                return Err((
                    403,
                    json!({
                        "error": "threshold TLS signing denied: requester node has no active boot-gate key",
                        "node_id": clean,
                    }),
                ));
            }
            match entry.last_heartbeat_unix {
                Some(last_hb) if now.saturating_sub(last_hb) <= self.heartbeat_ttl_secs => {}
                _ => {
                    return Err((
                        403,
                        json!({
                            "error": "threshold TLS signing denied: requester node boot-gate heartbeat is missing or stale",
                            "node_id": clean,
                        }),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn populate_status_fields(&self, status_obj: &mut JsonValue) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let quarantined_nodes: Vec<String> = inner
            .nodes
            .values()
            .filter(|n| n.quarantined)
            .map(|n| n.node_id.clone())
            .collect();
        if let Some(map) = status_obj.as_object_mut() {
            map.insert(
                "boot_gate_enabled".to_string(),
                json!(self.operator_pubkey.is_some()),
            );
            map.insert(
                "boot_gate_enforcement_mode".to_string(),
                json!(self.enforcement_mode.as_str()),
            );
            map.insert(
                "boot_gate_require_sev_report".to_string(),
                json!(self.require_sev_report),
            );
            map.insert("boot_gate_nodes".to_string(), json!(inner.nodes.len()));
            map.insert(
                "boot_gate_log_entries".to_string(),
                json!(inner.boot_log.len()),
            );
            map.insert(
                "boot_gate_quarantined_nodes".to_string(),
                json!(quarantined_nodes),
            );
        }
    }

    /// Admin-only (`POST /api/v1/boot-gate/register`): loads Half 2 of a UKI's disk
    /// unseal key into Monarch locked RAM, pins its SEV-SNP `CHIP_ID` and optional
    /// VCEK public key / node-bound API key hash, and optionally clears an existing
    /// quarantine after operator investigation.
    pub fn handle_register(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (
                403,
                json!({ "error": "boot-gate register requires admin peer" }),
            );
        }
        #[derive(Deserialize)]
        struct RegisterReq {
            node_id: String,
            unseal_half_hex: String,
            #[serde(default)]
            pinned_chip_id_hex: Option<String>,
            #[serde(default)]
            pinned_vcek_pubkey_sec1_b64: Option<String>,
            #[serde(default)]
            node_api_key: Option<String>,
            #[serde(default)]
            node_api_key_sha256_hex: Option<String>,
            #[serde(default)]
            expected_measurement_hex: Option<String>,
            #[serde(default)]
            clear_quarantine: bool,
        }
        let parsed: Result<RegisterReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let mut req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for boot-gate register" }),
                );
            }
        };
        let node_id = req.node_id.trim().to_string();
        if !valid_node_id(&node_id) {
            zeroize_with_fence(&mut req.unseal_half_hex);
            if let Some(ref mut k) = req.node_api_key {
                zeroize_with_fence(k);
            }
            return (400, json!({ "error": "invalid node_id" }));
        }
        let Ok(half_arr) = decode_fixed_hex::<32>(&req.unseal_half_hex) else {
            zeroize_with_fence(&mut req.unseal_half_hex);
            if let Some(ref mut k) = req.node_api_key {
                zeroize_with_fence(k);
            }
            return (
                400,
                json!({ "error": "unseal_half_hex must be 32 bytes (64 hex chars)" }),
            );
        };
        zeroize_with_fence(&mut req.unseal_half_hex);

        let node_api_key_hash = if let Some(ref mut raw_key) = req.node_api_key {
            let trimmed = raw_key.trim().to_string();
            zeroize_with_fence(raw_key);
            if trimmed.is_empty() {
                None
            } else {
                let digest = Sha256::digest(trimmed.as_bytes());
                Some(HEXLOWER.encode(&digest))
            }
        } else if let Some(raw_hash) = req
            .node_api_key_sha256_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match decode_fixed_hex::<32>(raw_hash) {
                Ok(b) => Some(HEXLOWER.encode(&b)),
                Err(_) => {
                    return (
                        400,
                        json!({ "error": "node_api_key_sha256_hex must be 32 bytes (64 hex chars)" }),
                    );
                }
            }
        } else {
            None
        };

        let pinned_chip = match req
            .pinned_chip_id_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match decode_fixed_hex::<64>(raw) {
                Ok(b) => Some(HEXLOWER.encode(&b)),
                Err(_) => {
                    return (
                        400,
                        json!({ "error": "pinned_chip_id_hex must be 64 bytes (128 hex chars)" }),
                    );
                }
            },
            None => None,
        };
        let expected_meas = match req
            .expected_measurement_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match decode_fixed_hex::<48>(raw) {
                Ok(b) => Some(HEXLOWER.encode(&b)),
                Err(_) => {
                    return (
                        400,
                        json!({ "error": "expected_measurement_hex must be 48 bytes (96 hex chars)" }),
                    );
                }
            },
            None => None,
        };

        let pinned_vcek = match req
            .pinned_vcek_pubkey_sec1_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match parse_pinned_p384_pubkey_b64(raw) {
                Ok(pk) => Some(BASE64.encode(&pk)),
                Err(_) => {
                    return (
                        400,
                        json!({ "error": "pinned_vcek_pubkey_sec1_b64 must be a 97-byte uncompressed P-384 SEC1 public key" }),
                    );
                }
            },
            None => None,
        };

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.nodes.contains_key(&node_id) && inner.nodes.len() >= MAX_BOOT_GATE_NODES {
            return (400, json!({ "error": "maximum boot-gate nodes reached" }));
        }
        let entry = inner
            .nodes
            .entry(node_id.clone())
            .or_insert_with(|| BootGateNodeRecord {
                node_id: node_id.clone(),
                pinned_chip_id_hex: None,
                pinned_vcek_pubkey_sec1_b64: None,
                node_api_key_sha256_hex: None,
                active_boot_pubkey_hex: None,
                expected_measurement_hex: None,
                unseal_half: None,
                last_heartbeat_unix: None,
                last_authorized_boot_unix: None,
                quarantined: false,
                quarantine_reason: None,
                quarantined_at_unix: None,
            });
        entry.unseal_half = Some(Zeroizing::new(half_arr));
        if pinned_chip.is_some() {
            entry.pinned_chip_id_hex = pinned_chip;
        }
        if pinned_vcek.is_some() {
            entry.pinned_vcek_pubkey_sec1_b64 = pinned_vcek;
        }
        if node_api_key_hash.is_some() {
            entry.node_api_key_sha256_hex = node_api_key_hash;
        }
        if expected_meas.is_some() {
            entry.expected_measurement_hex = expected_meas;
        }
        if req.clear_quarantine {
            entry.quarantined = false;
            entry.quarantine_reason = None;
            entry.quarantined_at_unix = None;
        }
        let resp = json!({
            "ok": true,
            "node_id": entry.node_id,
            "pinned_chip_id_hex": entry.pinned_chip_id_hex,
            "pinned_vcek_configured": entry.pinned_vcek_pubkey_sec1_b64.is_some(),
            "node_api_key_configured": entry.node_api_key_sha256_hex.is_some(),
            "quarantined": entry.quarantined,
        });
        self.persist(&inner);
        (200, resp)
    }

    /// Boot-time unseal gate (`POST /api/v1/boot-gate/unseal`):
    /// Refuses Half 2 and immediately quarantines any authenticated node that boots
    /// without a fresh, single-use operator-signed Boot Ticket or with a mismatched
    /// SEV-SNP `CHIP_ID`. Caller identity MUST be bound to `node_id` via either a
    /// registered per-node `node_api_key` or a cryptographically verified SEV-SNP
    /// report matching the node's pinned `CHIP_ID` / VCEK BEFORE quarantining so a
    /// peer holding the shared oracle API key can never quarantine a victim node.
    /// In `Observe` mode, missing SEV-SNP reports are never bypassed, Half 2 is never
    /// released to an unverified or mismatched caller, and `active_boot_pubkey_hex` is
    /// never overwritten by an unverified or mismatched caller.
    pub fn handle_unseal(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct BootTicketWire {
            nonce_hex: String,
            expires_at: u64,
            signature_hex: String,
            #[serde(default)]
            reason: Option<String>,
        }
        #[derive(Deserialize)]
        struct BootUnsealReq {
            node_id: String,
            measurement_hex: String,
            chip_id_hex: String,
            boot_pubkey_hex: String,
            x25519_pubkey_hex: String,
            #[serde(default)]
            node_api_key: Option<String>,
            #[serde(default)]
            sev_snp_report_b64: Option<String>,
            // Never trusted: accepted only for backwards-compatible deserialization and ignored.
            #[serde(default)]
            #[allow(dead_code)]
            vcek_pubkey_sec1_b64: Option<String>,
            #[serde(default)]
            vcek_cert_der_b64: Option<String>,
            #[serde(default)]
            ask_cert_der_b64: Option<String>,
            #[serde(default)]
            ark_cert_der_b64: Option<String>,
            #[serde(default)]
            cert_chain_pem: Option<String>,
            #[serde(default)]
            ticket: Option<BootTicketWire>,
        }
        let parsed: Result<BootUnsealReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let mut req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for boot-gate unseal" }),
                );
            }
        };
        let provided_node_key_hash: Option<[u8; 32]> = req.node_api_key.as_mut().and_then(|k| {
            let trimmed = k.trim().to_string();
            zeroize_with_fence(k);
            if trimmed.is_empty() {
                None
            } else {
                Some(Sha256::digest(trimmed.as_bytes()).into())
            }
        });
        let Some(op_pk) = self.operator_pubkey else {
            return (
                503,
                json!({ "error": "MONARCH_BOOT_GATE_OPERATOR_PUBKEY_HEX is not configured" }),
            );
        };

        let node_id = req.node_id.trim();
        let Ok(meas_bytes) = decode_fixed_hex::<48>(&req.measurement_hex) else {
            return (400, json!({ "error": "measurement_hex must be 48 bytes" }));
        };
        let meas_hex = HEXLOWER.encode(&meas_bytes);
        let Ok(chip_bytes) = decode_fixed_hex::<64>(&req.chip_id_hex) else {
            return (400, json!({ "error": "chip_id_hex must be 64 bytes" }));
        };
        let chip_hex = HEXLOWER.encode(&chip_bytes);
        let Ok(boot_pk_bytes) = decode_fixed_hex::<32>(&req.boot_pubkey_hex) else {
            return (400, json!({ "error": "boot_pubkey_hex must be 32 bytes" }));
        };
        let boot_pk_hex = HEXLOWER.encode(&boot_pk_bytes);
        let Ok(recipient_x25519) = decode_fixed_hex::<32>(&req.x25519_pubkey_hex) else {
            return (
                400,
                json!({ "error": "x25519_pubkey_hex must be 32 bytes" }),
            );
        };
        let x25519_pk_hex = HEXLOWER.encode(&recipient_x25519);

        let (
            node_registered,
            pinned_vcek_for_node,
            pinned_chip_for_node,
            expected_node_key_hash_hex,
        ) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match inner.nodes.get(node_id) {
                Some(n) => (
                    true,
                    n.pinned_vcek_pubkey_sec1_b64.clone(),
                    n.pinned_chip_id_hex.clone(),
                    n.node_api_key_sha256_hex.clone(),
                ),
                None => (false, None, None, None),
            }
        };

        let node_key_verified = match expected_node_key_hash_hex.as_deref() {
            Some(expected_hex) => {
                match (decode_fixed_hex::<32>(expected_hex), provided_node_key_hash) {
                    (Ok(expected), Some(actual)) => bool::from(expected.ct_eq(&actual)),
                    _ => false,
                }
            }
            None => false,
        };

        // If a per-node API key is configured for this node, require it immediately
        // before any SEV-SNP verification, quarantine, or Half-2 release.
        if expected_node_key_hash_hex.is_some() && !node_key_verified {
            return (
                401,
                json!({
                    "ok": false,
                    "quarantined": false,
                    "error": "invalid or missing node_api_key",
                    "action": "halt",
                }),
            );
        }

        let require_sev_report = self.require_sev_report || pinned_vcek_for_node.is_some();
        let now = unix_now_secs();

        let mut sev_report_cryptographically_verified = false;
        let sev_report_violation: Option<&'static str> = match req.sev_snp_report_b64.as_deref() {
            Some(b64) if !b64.trim().is_empty() => {
                match Self::verify_boot_sev_snp_report_with_roots_and_floors(
                    b64,
                    node_id,
                    &boot_pk_hex,
                    &x25519_pk_hex,
                    &meas_bytes,
                    &chip_bytes,
                    pinned_vcek_for_node.as_deref(),
                    req.vcek_cert_der_b64.as_deref(),
                    req.ask_cert_der_b64.as_deref(),
                    req.ark_cert_der_b64.as_deref(),
                    req.cert_chain_pem.as_deref(),
                    &self.trusted_ark_sha256,
                    self.tcb_floors,
                    now,
                ) {
                    Ok(()) => {
                        sev_report_cryptographically_verified = true;
                        None
                    }
                    Err(reason) => Some(reason),
                }
            }
            // NEVER bypass missing SEV-SNP reports, even in Observe mode.
            _ if require_sev_report => Some("missing_sev_snp_report"),
            _ => None,
        };

        if let Some(reason) = sev_report_violation {
            let mut resp = json!({
                "ok": false,
                "error": "invalid SEV-SNP attestation report",
                "reason": reason,
                "action": "halt",
            });
            if node_registered {
                let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if inner.nodes.contains_key(node_id) {
                    let log_entry = Self::append_boot_log(
                        &mut inner,
                        "sev_snp_verification_failed",
                        node_id,
                        &meas_hex,
                        &chip_bytes,
                        &boot_pk_hex,
                        reason,
                        now,
                    );
                    self.persist(&inner);
                    if let Some(map) = resp.as_object_mut() {
                        map.insert("boot_log_seq".to_string(), json!(log_entry.seq));
                        map.insert(
                            "boot_log_entry_hash_hex".to_string(),
                            json!(log_entry.entry_hash_hex),
                        );
                    }
                }
            }
            return (403, resp);
        }

        let sev_chip_bound_to_node = sev_report_cryptographically_verified
            && (pinned_chip_for_node.as_deref() == Some(chip_hex.as_str())
                || pinned_vcek_for_node.is_some());
        let caller_bound_to_node = node_key_verified || sev_chip_bound_to_node;

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(_) = inner.nodes.get(node_id) else {
            return (
                404,
                json!({ "error": "node_id not registered in Monarch boot-gate", "action": "halt" }),
            );
        };

        // Evaluate all Boot-Gate invariants (CHIP_ID pin, measurement pin, fresh single-use
        // operator-signed Ed25519 Boot Ticket) and collect any violation reason.
        let mut ticket_reason = "planned_boot".to_string();
        let mut ticket_nonce_to_burn: Option<(String, u64)> = None;
        let violation: Option<&'static str> = {
            let entry = inner.nodes.get(node_id).unwrap();
            if entry
                .pinned_chip_id_hex
                .as_ref()
                .is_some_and(|pinned| pinned != &chip_hex)
            {
                Some("chip_id_mismatch")
            } else if entry
                .expected_measurement_hex
                .as_ref()
                .is_some_and(|expected_m| expected_m != &meas_hex)
            {
                Some("measurement_mismatch")
            } else if let Some(ref ticket) = req.ticket {
                if let Some(ref r) = ticket.reason
                    && !r.trim().is_empty()
                {
                    ticket_reason = r.trim().to_string();
                }
                match (
                    decode_fixed_hex::<16>(&ticket.nonce_hex),
                    decode_fixed_hex::<64>(&ticket.signature_hex),
                ) {
                    (Err(_), _) => Some("invalid_boot_ticket_nonce"),
                    (_, Err(_)) => Some("invalid_boot_ticket_signature_encoding"),
                    (Ok(nonce_bytes), Ok(sig_bytes)) => {
                        let nonce_hex = HEXLOWER.encode(&nonce_bytes);
                        if ticket.expires_at < now
                            || ticket.expires_at.saturating_sub(now) > MAX_BOOT_TICKET_TTL_SECS
                        {
                            Some("expired_or_excessive_boot_ticket_ttl")
                        } else {
                            let canonical = Self::canonical_boot_ticket_payload(
                                node_id,
                                &meas_hex,
                                &chip_hex,
                                &nonce_hex,
                                ticket.expires_at,
                            );
                            if verify_ed25519_strict_bytes(&op_pk, canonical.as_bytes(), &sig_bytes)
                                .is_err()
                            {
                                Some("invalid_boot_ticket_signature")
                            } else if inner.used_nonces.contains_key(&nonce_hex) {
                                Some("replayed_boot_ticket")
                            } else {
                                ticket_nonce_to_burn = Some((nonce_hex, ticket.expires_at));
                                None
                            }
                        }
                    }
                }
            } else {
                Some("unexpected_reboot_without_boot_ticket")
            }
        };

        if let Some(reason) = violation {
            match self.enforcement_mode {
                BootGateEnforcementMode::Enforce => {
                    // NEVER quarantine a victim node from an unauthenticated / unbound caller.
                    // Caller identity must be cryptographically bound to this node via either
                    // its registered per-node `node_api_key` or a verified SEV-SNP report
                    // matching its pinned `CHIP_ID` / VCEK.
                    if !caller_bound_to_node {
                        return (
                            401,
                            json!({
                                "ok": false,
                                "quarantined": false,
                                "error": "unauthenticated boot-gate unseal caller cannot quarantine node",
                                "reason": reason,
                                "action": "halt",
                                "enforcement_mode": "enforce",
                            }),
                        );
                    }
                    let log_entry = Self::append_boot_log(
                        &mut inner,
                        "quarantined",
                        node_id,
                        &meas_hex,
                        &chip_bytes,
                        &boot_pk_hex,
                        reason,
                        now,
                    );
                    let entry = inner.nodes.get_mut(node_id).unwrap();
                    entry.quarantined = true;
                    entry.quarantine_reason = Some(reason.to_string());
                    entry.quarantined_at_unix = Some(now);
                    self.persist(&inner);
                    return (
                        403,
                        json!({
                            "ok": false,
                            "quarantined": true,
                            "reason": reason,
                            "action": "halt",
                            "enforcement_mode": "enforce",
                            "boot_log_seq": log_entry.seq,
                            "boot_log_entry_hash_hex": log_entry.entry_hash_hex,
                        }),
                    );
                }
                BootGateEnforcementMode::Observe => {
                    // In Observe mode, NEVER release Half 2 or overwrite `active_boot_pubkey_hex`
                    // for an unverified caller or a caller with a chip/measurement mismatch!
                    // Observe mode only tolerates a missing/expired/replayed boot ticket when
                    // caller identity is verified against this registered node and chip/measurement
                    // invariants pass.
                    let hard_mismatch =
                        matches!(reason, "chip_id_mismatch" | "measurement_mismatch");
                    if hard_mismatch || !caller_bound_to_node {
                        let log_entry = Self::append_boot_log(
                            &mut inner,
                            "unverified_unseal_rejected",
                            node_id,
                            &meas_hex,
                            &chip_bytes,
                            &boot_pk_hex,
                            reason,
                            now,
                        );
                        self.persist(&inner);
                        return (
                            403,
                            json!({
                                "ok": false,
                                "quarantined": false,
                                "error": "observe mode refuses unseal for unverified or mismatched caller",
                                "reason": reason,
                                "action": "halt",
                                "enforcement_mode": "observe",
                                "boot_log_seq": log_entry.seq,
                                "boot_log_entry_hash_hex": log_entry.entry_hash_hex,
                            }),
                        );
                    }
                }
            }
        }

        let Some(ref half) = inner.nodes.get(node_id).unwrap().unseal_half else {
            return (
                409,
                json!({
                    "ok": false,
                    "error": "Monarch does not currently hold unseal_half in RAM for this node",
                    "action": "halt",
                }),
            );
        };
        let half_copy = Zeroizing::new(**half);

        // Encrypt Half 2 end-to-end to the booting enclave's ephemeral X25519 key.
        let Ok(eph_kp) = FrostDkgTransportKeypair::generate() else {
            return (500, json!({ "error": "OS entropy unavailable" }));
        };
        let Ok((aead_nonce, ciphertext)) = frost_dkg_seal_share(
            &eph_kp,
            &recipient_x25519,
            &format!("boot_gate:{node_id}"),
            0,
            1,
            &half_copy,
        ) else {
            return (400, json!({ "error": "invalid enclave x25519_pubkey_hex" }));
        };

        if let Some((nonce_hex, expires_at)) = ticket_nonce_to_burn {
            // Evict strictly expired ticket nonces rather than clearing unexpired ones.
            inner.used_nonces.retain(|_, exp| *exp >= now);
            if inner.used_nonces.len() >= MAX_USED_TICKET_NONCES {
                // Fail closed if table is saturated with unexpired nonces.
                return (
                    429,
                    json!({ "error": "boot-gate nonce replay table saturated", "action": "halt" }),
                );
            }
            inner.used_nonces.insert(nonce_hex, expires_at);
        }

        let (log_event, log_reason) = match violation {
            Some(warn_reason) => ("unplanned_reboot_observed", warn_reason.to_string()),
            None => ("authorized_boot", ticket_reason),
        };
        let log_entry = Self::append_boot_log(
            &mut inner,
            log_event,
            node_id,
            &meas_hex,
            &chip_bytes,
            &boot_pk_hex,
            &log_reason,
            now,
        );

        let entry = inner.nodes.get_mut(node_id).unwrap();
        // Only TOFU-pin CHIP_ID after cryptographic VCEK verification succeeded;
        // never pin CHIP_ID from an unverified report.
        if entry.pinned_chip_id_hex.is_none() && sev_report_cryptographically_verified {
            entry.pinned_chip_id_hex = Some(chip_hex);
        }
        entry.active_boot_pubkey_hex = Some(boot_pk_hex);
        entry.last_authorized_boot_unix = Some(now);
        entry.last_heartbeat_unix = Some(now);
        if violation.is_none() {
            entry.quarantined = false;
            entry.quarantine_reason = None;
            entry.quarantined_at_unix = None;
        }
        self.persist(&inner);

        (
            200,
            json!({
                "ok": true,
                "node_id": node_id,
                "action": "unseal",
                "enforcement_mode": self.enforcement_mode.as_str(),
                "sev_snp_verified": sev_report_cryptographically_verified,
                "warning": violation,
                "boot_log_seq": log_entry.seq,
                "boot_log_entry_hash_hex": log_entry.entry_hash_hex,
                "monarch_x25519_pubkey_hex": HEXLOWER.encode(&eph_kp.public_key_bytes()),
                "nonce_hex": HEXLOWER.encode(&aead_nonce),
                "sealed_unseal_half_hex": HEXLOWER.encode(&ciphertext),
            }),
        )
    }

    /// Continuous liveness heartbeat (`POST /api/v1/boot-gate/heartbeat`):
    /// Always verifies the Ed25519 signature FIRST before mutating state so an
    /// unauthenticated or cross-node caller can never DoS-quarantine a healthy node.
    /// Quarantine on `boot_pubkey` swap requires node-level authentication via either
    /// a registered per-node `node_api_key` or a cryptographically verified SEV-SNP
    /// report matching the node's pinned `CHIP_ID`.
    pub fn handle_heartbeat(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct HeartbeatReq {
            node_id: String,
            timestamp: u64,
            epoch_beacon: String,
            boot_pubkey_hex: String,
            signature_hex: String,
            #[serde(default)]
            node_api_key: Option<String>,
            #[serde(default)]
            sev_snp_report_b64: Option<String>,
            #[serde(default)]
            vcek_cert_der_b64: Option<String>,
            #[serde(default)]
            ask_cert_der_b64: Option<String>,
            #[serde(default)]
            ark_cert_der_b64: Option<String>,
            #[serde(default)]
            cert_chain_pem: Option<String>,
        }
        let parsed: Result<HeartbeatReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let mut req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for boot-gate heartbeat" }),
                );
            }
        };
        let now = unix_now_secs();
        if now.abs_diff(req.timestamp) > HEARTBEAT_MAX_SKEW_SECS {
            if let Some(ref mut k) = req.node_api_key {
                zeroize_with_fence(k);
            }
            return (400, json!({ "error": "heartbeat timestamp skew exceeded" }));
        }
        let Ok(reported_pk) = decode_fixed_hex::<32>(&req.boot_pubkey_hex) else {
            if let Some(ref mut k) = req.node_api_key {
                zeroize_with_fence(k);
            }
            return (400, json!({ "error": "invalid boot_pubkey_hex" }));
        };
        let reported_pk_hex = HEXLOWER.encode(&reported_pk);
        let Ok(sig_bytes) = decode_fixed_hex::<64>(&req.signature_hex) else {
            if let Some(ref mut k) = req.node_api_key {
                zeroize_with_fence(k);
            }
            return (400, json!({ "error": "invalid signature_hex" }));
        };

        let node_id = req.node_id.trim();
        let canonical =
            Self::canonical_heartbeat_payload(node_id, req.timestamp, &req.epoch_beacon);
        // Verify Ed25519 signature over canonical_heartbeat_payload FIRST before any state lookup/mutation.
        if verify_ed25519_strict_bytes(&reported_pk, canonical.as_bytes(), &sig_bytes).is_err() {
            if let Some(ref mut k) = req.node_api_key {
                zeroize_with_fence(k);
            }
            return (401, json!({ "error": "invalid heartbeat signature" }));
        }

        let provided_node_key_hash: Option<[u8; 32]> = req.node_api_key.as_mut().and_then(|k| {
            let trimmed = k.trim().to_string();
            zeroize_with_fence(k);
            if trimmed.is_empty() {
                None
            } else {
                Some(Sha256::digest(trimmed.as_bytes()).into())
            }
        });

        let snapshot = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = inner.nodes.get(node_id) else {
                return (404, json!({ "error": "unknown boot-gate node_id" }));
            };
            (
                entry.quarantined,
                entry.quarantine_reason.clone(),
                entry.active_boot_pubkey_hex.clone(),
                entry.node_api_key_sha256_hex.clone(),
                entry.pinned_vcek_pubkey_sec1_b64.clone(),
                entry.pinned_chip_id_hex.clone(),
            )
        };

        let (
            is_quarantined,
            quarantine_reason,
            active_pk_hex,
            expected_node_key_hash_hex,
            pinned_vcek_b64,
            pinned_chip_hex,
        ) = snapshot;

        if is_quarantined {
            return (
                403,
                json!({
                    "ok": false,
                    "quarantined": true,
                    "reason": quarantine_reason,
                }),
            );
        }

        let node_key_verified = match expected_node_key_hash_hex.as_deref() {
            Some(expected_hex) => {
                match (decode_fixed_hex::<32>(expected_hex), provided_node_key_hash) {
                    (Ok(expected), Some(actual)) => bool::from(expected.ct_eq(&actual)),
                    _ => false,
                }
            }
            None => false,
        };

        // Normal path: reported boot key matches the active registered boot key.
        if active_pk_hex.as_deref() == Some(reported_pk_hex.as_str()) {
            if expected_node_key_hash_hex.is_some() && !node_key_verified {
                return (401, json!({ "error": "invalid or missing node_api_key" }));
            }
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = inner.nodes.get_mut(node_id) else {
                return (404, json!({ "error": "unknown boot-gate node_id" }));
            };
            if entry.quarantined {
                return (
                    403,
                    json!({
                        "ok": false,
                        "quarantined": true,
                        "reason": entry.quarantine_reason,
                    }),
                );
            }
            if entry.active_boot_pubkey_hex.as_deref() != Some(reported_pk_hex.as_str()) {
                return (
                    401,
                    json!({ "error": "heartbeat boot key rotated concurrently" }),
                );
            }
            entry.last_heartbeat_unix = Some(now);
            return (
                200,
                json!({ "ok": true, "node_id": node_id, "quarantined": false }),
            );
        }

        // Key-swap path: NEVER quarantine on an unauthenticated heartbeat!
        // Require either a valid per-node `node_api_key` OR a cryptographically verified
        // SEV-SNP report proving the hardware blade (matching pinned CHIP_ID) swapped keys.
        let sev_swap_authenticated = match (
            req.sev_snp_report_b64
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            pinned_chip_hex
                .as_deref()
                .and_then(|h| decode_fixed_hex::<64>(h).ok()),
        ) {
            (Some(report_b64), Some(pinned_chip)) => Self::verify_heartbeat_sev_snp_report(
                report_b64,
                node_id,
                &reported_pk_hex,
                &pinned_chip,
                pinned_vcek_b64.as_deref(),
                req.vcek_cert_der_b64.as_deref(),
                req.ask_cert_der_b64.as_deref(),
                req.ark_cert_der_b64.as_deref(),
                req.cert_chain_pem.as_deref(),
                &self.trusted_ark_sha256,
                self.tcb_floors,
                now,
            )
            .is_ok(),
            _ => false,
        };

        if !node_key_verified && !sev_swap_authenticated {
            return (
                401,
                json!({
                    "error": "heartbeat boot_pubkey_hex does not match active boot key",
                }),
            );
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = inner.nodes.get(node_id) else {
            return (404, json!({ "error": "unknown boot-gate node_id" }));
        };
        let chip_bytes = entry
            .pinned_chip_id_hex
            .as_deref()
            .and_then(|h| decode_fixed_hex::<64>(h).ok())
            .unwrap_or([0u8; 64]);
        let meas_hex = entry
            .expected_measurement_hex
            .clone()
            .unwrap_or_else(|| "0".repeat(96));
        let log_entry = Self::append_boot_log(
            &mut inner,
            "quarantined",
            node_id,
            &meas_hex,
            &chip_bytes,
            &reported_pk_hex,
            "unexpected_boot_pubkey_change",
            now,
        );
        let entry = inner.nodes.get_mut(node_id).unwrap();
        entry.quarantined = true;
        entry.quarantine_reason = Some("unexpected_boot_pubkey_change".to_string());
        entry.quarantined_at_unix = Some(now);
        self.persist(&inner);
        (
            403,
            json!({
                "ok": false,
                "quarantined": true,
                "reason": "unexpected_boot_pubkey_change",
                "boot_log_seq": log_entry.seq,
                "boot_log_entry_hash_hex": log_entry.entry_hash_hex,
            }),
        )
    }

    /// Verifies a SEV-SNP report against either an admin-pinned P-384 VCEK public key
    /// or a full AMD ARK -> ASK -> VCEK X.509 certificate chain pinned to trusted AMD
    /// ARK fingerprints with OID `1.3.6.1.4.1.3704.1.4` (`hwID`) matching `report[416..480]`.
    /// Always fails closed (`Err("unverified_sev_snp_vcek")`) if no verified VCEK key exists.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_boot_sev_snp_report(
        report_b64: &str,
        node_id: &str,
        boot_pk_hex: &str,
        x25519_pk_hex: &str,
        expected_meas: &[u8; 48],
        expected_chip: &[u8; 64],
        pinned_vcek_pubkey_sec1_b64: Option<&str>,
        vcek_cert_der_b64: Option<&str>,
        ask_cert_der_b64: Option<&str>,
        ark_cert_der_b64: Option<&str>,
        cert_chain_pem: Option<&str>,
    ) -> Result<(), &'static str> {
        let roots = default_trusted_amd_ark_sha256();
        Self::verify_boot_sev_snp_report_with_roots(
            report_b64,
            node_id,
            boot_pk_hex,
            x25519_pk_hex,
            expected_meas,
            expected_chip,
            pinned_vcek_pubkey_sec1_b64,
            vcek_cert_der_b64,
            ask_cert_der_b64,
            ark_cert_der_b64,
            cert_chain_pem,
            &roots,
            unix_now_secs(),
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_boot_sev_snp_report_with_roots(
        report_b64: &str,
        node_id: &str,
        boot_pk_hex: &str,
        x25519_pk_hex: &str,
        expected_meas: &[u8; 48],
        expected_chip: &[u8; 64],
        pinned_vcek_pubkey_sec1_b64: Option<&str>,
        vcek_cert_der_b64: Option<&str>,
        ask_cert_der_b64: Option<&str>,
        ark_cert_der_b64: Option<&str>,
        cert_chain_pem: Option<&str>,
        trusted_ark_sha256: &BTreeSet<[u8; 32]>,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        Self::verify_boot_sev_snp_report_with_roots_and_floors(
            report_b64,
            node_id,
            boot_pk_hex,
            x25519_pk_hex,
            expected_meas,
            expected_chip,
            pinned_vcek_pubkey_sec1_b64,
            vcek_cert_der_b64,
            ask_cert_der_b64,
            ark_cert_der_b64,
            cert_chain_pem,
            trusted_ark_sha256,
            SevSnpTcbFloors::default(),
            now_unix,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_boot_sev_snp_report_with_roots_and_floors(
        report_b64: &str,
        node_id: &str,
        boot_pk_hex: &str,
        x25519_pk_hex: &str,
        expected_meas: &[u8; 48],
        expected_chip: &[u8; 64],
        pinned_vcek_pubkey_sec1_b64: Option<&str>,
        vcek_cert_der_b64: Option<&str>,
        ask_cert_der_b64: Option<&str>,
        ark_cert_der_b64: Option<&str>,
        cert_chain_pem: Option<&str>,
        trusted_ark_sha256: &BTreeSet<[u8; 32]>,
        tcb_floors: SevSnpTcbFloors,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        let report = BASE64
            .decode(report_b64.trim().as_bytes())
            .map_err(|_| "invalid_sev_snp_report_base64")?;
        if report.len() != 1184 {
            return Err("invalid_sev_snp_report_length");
        }
        let version = u32::from_le_bytes(report[0..4].try_into().unwrap());
        if version < 2 {
            return Err("unsupported_sev_snp_report_version");
        }
        let policy = u64::from_le_bytes(report[8..16].try_into().unwrap());
        let debug_bit = (policy >> 19) & 1;
        let migrate_ma_bit = (policy >> 18) & 1;
        if debug_bit != 0 || migrate_ma_bit != 0 {
            return Err("unsafe_sev_snp_guest_policy");
        }
        let vmpl = u32::from_le_bytes(report[48..52].try_into().unwrap());
        if vmpl != 0 {
            return Err("non_zero_sev_snp_vmpl");
        }
        let mut expected_data_hasher = Sha512::new();
        expected_data_hasher.update(b"elektrine-boot-gate-v1\0");
        expected_data_hasher.update(node_id.as_bytes());
        expected_data_hasher.update(b"\0");
        expected_data_hasher.update(boot_pk_hex.as_bytes());
        expected_data_hasher.update(b"\0");
        expected_data_hasher.update(x25519_pk_hex.as_bytes());
        let expected_report_data = expected_data_hasher.finalize();
        if report[80..144] != expected_report_data[..] {
            return Err("sev_snp_report_data_mismatch");
        }
        if report[144..192] != expected_meas[..] {
            return Err("sev_snp_report_measurement_mismatch");
        }
        if expected_chip.iter().all(|&b| b == 0) || report[416..480] != expected_chip[..] {
            return Err("sev_snp_report_chip_id_mismatch");
        }
        if report[672..1184].iter().all(|&b| b == 0) {
            return Err("unsigned_sev_snp_report");
        }
        // AMD SEV-SNP ABI encodes 48B r at 672..720 with 24 zero padding bytes at 720..744,
        // and 48B s at 744..792 with 24 zero padding bytes at 792..816.
        if report[720..744].iter().any(|&b| b != 0) || report[792..816].iter().any(|&b| b != 0) {
            return Err("invalid_sev_snp_signature_padding");
        }

        let resolved = resolve_verified_vcek_pubkey(
            pinned_vcek_pubkey_sec1_b64,
            vcek_cert_der_b64,
            ask_cert_der_b64,
            ark_cert_der_b64,
            cert_chain_pem,
            expected_chip,
            trusted_ark_sha256,
            now_unix,
        )?;

        let generation = resolved
            .generation
            .or_else(|| detect_generation_from_report(&report, version))
            .unwrap_or(SevSnpGeneration::Milan);
        let reported_tcb = verify_report_tcb_floors(&report, generation, tcb_floors)?;
        if let Some(cert_spls) = resolved.vcek_spls {
            verify_vcek_spl_matches_report(cert_spls, reported_tcb, generation)?;
        }

        let mut sig_be = [0u8; 96];
        for i in 0..48 {
            sig_be[i] = report[672 + 47 - i];
            sig_be[48 + i] = report[744 + 47 - i];
        }
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &resolved.pubkey)
            .verify(&report[0..672], &sig_be)
            .map_err(|_| "sev_snp_vcek_p384_signature_invalid")?;

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_heartbeat_sev_snp_report(
        report_b64: &str,
        node_id: &str,
        reported_boot_pk_hex: &str,
        pinned_chip: &[u8; 64],
        pinned_vcek_pubkey_sec1_b64: Option<&str>,
        vcek_cert_der_b64: Option<&str>,
        ask_cert_der_b64: Option<&str>,
        ark_cert_der_b64: Option<&str>,
        cert_chain_pem: Option<&str>,
        trusted_ark_sha256: &BTreeSet<[u8; 32]>,
        tcb_floors: SevSnpTcbFloors,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        let report = BASE64
            .decode(report_b64.trim().as_bytes())
            .map_err(|_| "invalid_sev_snp_report_base64")?;
        if report.len() != 1184 {
            return Err("invalid_sev_snp_report_length");
        }
        let version = u32::from_le_bytes(report[0..4].try_into().unwrap());
        if version < 2 {
            return Err("unsupported_sev_snp_report_version");
        }
        let policy = u64::from_le_bytes(report[8..16].try_into().unwrap());
        if ((policy >> 19) & 1) != 0 || ((policy >> 18) & 1) != 0 {
            return Err("unsafe_sev_snp_guest_policy");
        }
        let vmpl = u32::from_le_bytes(report[48..52].try_into().unwrap());
        if vmpl != 0 {
            return Err("non_zero_sev_snp_vmpl");
        }
        let mut expected_data_hasher = Sha512::new();
        expected_data_hasher.update(b"elektrine-boot-hb-sev-v1\0");
        expected_data_hasher.update(node_id.as_bytes());
        expected_data_hasher.update(b"\0");
        expected_data_hasher.update(reported_boot_pk_hex.as_bytes());
        let expected_report_data = expected_data_hasher.finalize();
        if report[80..144] != expected_report_data[..] {
            return Err("sev_snp_report_data_mismatch");
        }
        if pinned_chip.iter().all(|&b| b == 0) || report[416..480] != pinned_chip[..] {
            return Err("sev_snp_report_chip_id_mismatch");
        }
        if report[672..1184].iter().all(|&b| b == 0) {
            return Err("unsigned_sev_snp_report");
        }
        if report[720..744].iter().any(|&b| b != 0) || report[792..816].iter().any(|&b| b != 0) {
            return Err("invalid_sev_snp_signature_padding");
        }

        let resolved = resolve_verified_vcek_pubkey(
            pinned_vcek_pubkey_sec1_b64,
            vcek_cert_der_b64,
            ask_cert_der_b64,
            ark_cert_der_b64,
            cert_chain_pem,
            pinned_chip,
            trusted_ark_sha256,
            now_unix,
        )?;

        let generation = resolved
            .generation
            .or_else(|| detect_generation_from_report(&report, version))
            .unwrap_or(SevSnpGeneration::Milan);
        let reported_tcb = verify_report_tcb_floors(&report, generation, tcb_floors)?;
        if let Some(cert_spls) = resolved.vcek_spls {
            verify_vcek_spl_matches_report(cert_spls, reported_tcb, generation)?;
        }

        let mut sig_be = [0u8; 96];
        for i in 0..48 {
            sig_be[i] = report[672 + 47 - i];
            sig_be[48 + i] = report[744 + 47 - i];
        }
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &resolved.pubkey)
            .verify(&report[0..672], &sig_be)
            .map_err(|_| "sev_snp_vcek_p384_signature_invalid")?;
        Ok(())
    }

    fn enforces_registered_nodes_locked(&self, _inner: &BootGateInner) -> bool {
        self.enforcement_mode == BootGateEnforcementMode::Enforce
    }

    pub fn enforces_registered_nodes(&self) -> bool {
        self.enforcement_mode == BootGateEnforcementMode::Enforce
    }

    pub fn is_node_quarantined(&self, node_id: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .nodes
            .get(node_id.trim())
            .map(|n| n.quarantined)
            .unwrap_or(false)
    }

    pub fn quarantine_reason(&self, node_id: &str) -> Option<String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .nodes
            .get(node_id.trim())
            .filter(|n| n.quarantined)
            .and_then(|n| n.quarantine_reason.clone())
    }

    pub fn handle_status(&self) -> (u16, JsonValue) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let nodes: Vec<JsonValue> = inner
            .nodes
            .values()
            .map(|n| {
                json!({
                    "node_id": n.node_id,
                    "pinned_chip_id_hex": n.pinned_chip_id_hex,
                    "pinned_vcek_configured": n.pinned_vcek_pubkey_sec1_b64.is_some(),
                    "node_api_key_configured": n.node_api_key_sha256_hex.is_some(),
                    "active_boot_pubkey_hex": n.active_boot_pubkey_hex,
                    "unseal_half_loaded": n.unseal_half.is_some(),
                    "last_authorized_boot_unix": n.last_authorized_boot_unix,
                    "last_heartbeat_unix": n.last_heartbeat_unix,
                    "quarantined": n.quarantined,
                    "quarantine_reason": n.quarantine_reason,
                    "quarantined_at_unix": n.quarantined_at_unix,
                })
            })
            .collect();
        (
            200,
            json!({
                "ok": true,
                "enforcement_mode": self.enforcement_mode.as_str(),
                "require_sev_report": self.require_sev_report,
                "nodes": nodes,
            }),
        )
    }

    /// Returns the append-only, hash-chained Boot Transparency Log (`GET /api/v1/boot-gate/log`).
    pub fn handle_boot_log(&self) -> (u16, JsonValue) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let head_hash_hex = inner
            .boot_log
            .last()
            .map(|e| e.entry_hash_hex.clone())
            .unwrap_or_else(|| "0".repeat(64));
        (
            200,
            json!({
                "ok": true,
                "enforcement_mode": self.enforcement_mode.as_str(),
                "head_seq": inner.next_boot_log_seq,
                "head_hash_hex": head_hash_hex,
                "entries": inner.boot_log,
            }),
        )
    }
}

// ---------------------------------------------------------------------------
// Strict ASN.1 DER X.509 parser and AMD ARK -> ASK -> VCEK chain verification
// ---------------------------------------------------------------------------

fn parse_pinned_p384_pubkey_b64(raw_pk: &str) -> Result<[u8; 97], &'static str> {
    let decoded = BASE64
        .decode(raw_pk.trim().as_bytes())
        .map_err(|_| "invalid_vcek_pubkey_base64")?;
    if decoded.len() != 97 || decoded[0] != 0x04 {
        return Err("invalid_vcek_p384_pubkey");
    }
    let mut arr = [0u8; 97];
    arr.copy_from_slice(&decoded);
    Ok(arr)
}

#[derive(Clone, Copy, Debug)]
struct VcekCertSplExtensions {
    bl_spl: Option<u8>,
    tee_spl: Option<u8>,
    snp_spl: Option<u8>,
    ucode_spl: Option<u8>,
    fmc_spl: Option<u8>,
}

struct ResolvedVcek {
    pubkey: [u8; 97],
    generation: Option<SevSnpGeneration>,
    vcek_spls: Option<VcekCertSplExtensions>,
}

fn detect_generation_from_report(report: &[u8], version: u32) -> Option<SevSnpGeneration> {
    if version < 3 || report.len() <= REPORT_CPUID_MOD_ID_OFFSET {
        return None;
    }
    let fam = report[REPORT_CPUID_FAM_ID_OFFSET];
    let model = report[REPORT_CPUID_MOD_ID_OFFSET];
    match (fam, model) {
        (25, m) if m <= 0x0f => Some(SevSnpGeneration::Milan),
        (25, m) if (0x10..=0x1f).contains(&m) || (0xa0..=0xaf).contains(&m) => {
            Some(SevSnpGeneration::Genoa)
        }
        (26, _) => Some(SevSnpGeneration::Turin),
        _ => None,
    }
}

fn detect_generation_from_ark_fp(ark_fp: &[u8; 32]) -> Option<SevSnpGeneration> {
    let fp_hex = HEXLOWER.encode(ark_fp);
    if fp_hex == AMD_ARK_SHA256_MILAN {
        Some(SevSnpGeneration::Milan)
    } else if fp_hex == AMD_ARK_SHA256_GENOA {
        Some(SevSnpGeneration::Genoa)
    } else if fp_hex == AMD_ARK_SHA256_TURIN {
        Some(SevSnpGeneration::Turin)
    } else {
        None
    }
}

fn detect_generation_from_product_name(name: &str) -> Option<SevSnpGeneration> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.starts_with("milan") {
        Some(SevSnpGeneration::Milan)
    } else if lower.starts_with("genoa")
        || lower.starts_with("bergamo")
        || lower.starts_with("siena")
    {
        Some(SevSnpGeneration::Genoa)
    } else if lower.starts_with("turin") {
        Some(SevSnpGeneration::Turin)
    } else {
        None
    }
}

fn parse_optional_report_tcb(
    report: &[u8],
    offset: usize,
    generation: SevSnpGeneration,
) -> Option<SevSnpTcb> {
    let slice = report.get(offset..offset + 8)?;
    if slice.iter().all(|&b| b == 0) {
        return None;
    }
    Some(SevSnpTcb::from_slice(slice, generation))
}

fn verify_report_tcb_floors(
    report: &[u8],
    generation: SevSnpGeneration,
    floors: SevSnpTcbFloors,
) -> Result<SevSnpTcb, &'static str> {
    let floor = floors.for_generation(generation);
    let reported_slice = report
        .get(REPORT_REPORTED_TCB_OFFSET..REPORT_REPORTED_TCB_OFFSET + 8)
        .ok_or("sev_snp_reported_tcb_below_minimum_floor")?;
    if reported_slice.iter().all(|&b| b == 0) {
        return Err("sev_snp_reported_tcb_below_minimum_floor");
    }
    let reported_tcb = SevSnpTcb::from_slice(reported_slice, generation);

    let current_tcb = parse_optional_report_tcb(report, REPORT_CURRENT_TCB_OFFSET, generation);
    if let Some(current) = current_tcb
        && !current.meets_floor(floor, generation, None)
    {
        return Err("sev_snp_current_tcb_below_minimum_floor");
    }

    let committed_tcb = parse_optional_report_tcb(report, REPORT_COMMITTED_TCB_OFFSET, generation);
    if let Some(committed) = committed_tcb
        && !committed.meets_floor(floor, generation, None)
    {
        return Err("sev_snp_committed_tcb_below_minimum_floor");
    }

    let launch_tcb = parse_optional_report_tcb(report, REPORT_LAUNCH_TCB_OFFSET, generation);
    if let Some(launch) = launch_tcb
        && !launch.meets_floor(floor, generation, None)
    {
        return Err("sev_snp_launch_tcb_below_minimum_floor");
    }

    // Match Elektrine.Security.SevSnp and uki-seal: Milan hypervisors that pin
    // reported_tcb.snp_spl = 23 via SNP_SET_EXT_CONFIG while running patched
    // committed_tcb and launch_tcb (both already verified >= full floor) are allowed
    // reported_tcb.snp_spl >= 23, with bl_spl/tee_spl/ucode_spl still strictly floored.
    let reported_snp_override =
        if generation == SevSnpGeneration::Milan && committed_tcb.is_some() && launch_tcb.is_some()
        {
            Some(23)
        } else {
            None
        };
    if !reported_tcb.meets_floor(floor, generation, reported_snp_override) {
        return Err("sev_snp_reported_tcb_below_minimum_floor");
    }
    Ok(reported_tcb)
}

fn verify_vcek_spl_matches_report(
    cert_spls: VcekCertSplExtensions,
    reported_tcb: SevSnpTcb,
    generation: SevSnpGeneration,
) -> Result<(), &'static str> {
    let (Some(bl), Some(tee), Some(snp), Some(ucode)) = (
        cert_spls.bl_spl,
        cert_spls.tee_spl,
        cert_spls.snp_spl,
        cert_spls.ucode_spl,
    ) else {
        return Err("sev_snp_vcek_missing_spl_extension");
    };
    if bl != reported_tcb.bl_spl
        || tee != reported_tcb.tee_spl
        || snp != reported_tcb.snp_spl
        || ucode != reported_tcb.ucode_spl
    {
        return Err("sev_snp_vcek_spl_mismatch");
    }
    if generation == SevSnpGeneration::Turin {
        let Some(fmc) = cert_spls.fmc_spl else {
            return Err("sev_snp_vcek_missing_spl_extension");
        };
        if fmc != reported_tcb.fmc_spl {
            return Err("sev_snp_vcek_spl_mismatch");
        }
    }
    Ok(())
}

/// Resolves a trusted 97-byte uncompressed P-384 VCEK public key from either:
/// 1. An admin-registered `pinned_vcek_pubkey_sec1_b64` on the Monarch node record, OR
/// 2. Full AMD ARK -> ASK -> VCEK X.509 certificate chain verification pinned against
///    `trusted_ark_sha256` with VCEK extension `1.3.6.1.4.1.3704.1.4` matching `expected_chip`
///    and VCEK SPL OIDs extracted for matching against `reported_tcb`.
///
/// Fails closed (`Err("unverified_sev_snp_vcek")`) otherwise.
#[allow(clippy::too_many_arguments)]
fn resolve_verified_vcek_pubkey(
    pinned_vcek_pubkey_sec1_b64: Option<&str>,
    vcek_cert_der_b64: Option<&str>,
    ask_cert_der_b64: Option<&str>,
    ark_cert_der_b64: Option<&str>,
    cert_chain_pem: Option<&str>,
    expected_chip: &[u8; 64],
    trusted_ark_sha256: &BTreeSet<[u8; 32]>,
    now_unix: u64,
) -> Result<ResolvedVcek, &'static str> {
    if let Some(pinned) = pinned_vcek_pubkey_sec1_b64
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let pubkey = parse_pinned_p384_pubkey_b64(pinned)?;
        return Ok(ResolvedVcek {
            pubkey,
            generation: None,
            vcek_spls: None,
        });
    }

    let (vcek_der, ask_der, ark_der) = extract_vcek_ask_ark_ders(
        vcek_cert_der_b64,
        ask_cert_der_b64,
        ark_cert_der_b64,
        cert_chain_pem,
    )?;

    verify_amd_ark_ask_vcek_chain(
        &ark_der,
        &ask_der,
        &vcek_der,
        expected_chip,
        trusted_ark_sha256,
        now_unix,
    )
}

fn extract_vcek_ask_ark_ders(
    vcek_cert_der_b64: Option<&str>,
    ask_cert_der_b64: Option<&str>,
    ark_cert_der_b64: Option<&str>,
    cert_chain_pem: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), &'static str> {
    let mut pem_certs = Vec::new();
    if let Some(pem) = cert_chain_pem.map(str::trim).filter(|s| !s.is_empty()) {
        pem_certs = decode_pem_certificates(pem)?;
    }

    let vcek_der = if let Some(b64) = vcek_cert_der_b64.map(str::trim).filter(|s| !s.is_empty()) {
        BASE64
            .decode(b64.as_bytes())
            .map_err(|_| "invalid_vcek_cert_base64")?
    } else if pem_certs.len() == 3 {
        pem_certs[0].clone()
    } else {
        return Err("unverified_sev_snp_vcek");
    };

    let (ask_der, ark_der) = match (
        ask_cert_der_b64.map(str::trim).filter(|s| !s.is_empty()),
        ark_cert_der_b64.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(ask_b64), Some(ark_b64)) => {
            let ask = BASE64
                .decode(ask_b64.as_bytes())
                .map_err(|_| "invalid_ask_cert_base64")?;
            let ark = BASE64
                .decode(ark_b64.as_bytes())
                .map_err(|_| "invalid_ark_cert_base64")?;
            (ask, ark)
        }
        _ if pem_certs.len() == 2 => (pem_certs[0].clone(), pem_certs[1].clone()),
        _ if pem_certs.len() == 3 => (pem_certs[1].clone(), pem_certs[2].clone()),
        _ => return Err("unverified_sev_snp_vcek"),
    };

    Ok((vcek_der, ask_der, ark_der))
}

fn decode_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, &'static str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            return Err("invalid_cert_chain_pem");
        };
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = BASE64
            .decode(b64.as_bytes())
            .map_err(|_| "invalid_cert_chain_pem")?;
        out.push(der);
        if out.len() > 4 {
            return Err("invalid_cert_chain_pem");
        }
        rest = &after_begin[end + END.len()..];
    }
    if out.is_empty() {
        return Err("invalid_cert_chain_pem");
    }
    Ok(out)
}

#[derive(Debug)]
struct ParsedX509Cert<'a> {
    tbs_der: &'a [u8],
    issuer_der: &'a [u8],
    subject_der: &'a [u8],
    not_before_unix: u64,
    not_after_unix: u64,
    spki_alg_oid: &'a [u8],
    spki_param_oid: Option<&'a [u8]>,
    spki_pubkey: &'a [u8],
    sig_alg_oid: &'a [u8],
    sig_alg_params: Option<&'a [u8]>,
    signature: &'a [u8],
    is_ca: bool,
    key_cert_sign_disallowed: bool,
    amd_hwid: Option<&'a [u8]>,
    amd_product_name: Option<&'a str>,
    amd_bl_spl: Option<u8>,
    amd_tee_spl: Option<u8>,
    amd_snp_spl: Option<u8>,
    amd_ucode_spl: Option<u8>,
    amd_fmc_spl: Option<u8>,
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

fn parse_x509_der(der: &[u8]) -> Result<ParsedX509Cert<'_>, &'static str> {
    if der.len() < 64 || der.len() > 16_384 {
        return Err("invalid_x509_cert_der");
    }
    let (outer_tag, _, cert_body, trailing) = parse_der_tlv(der).ok_or("invalid_x509_cert_der")?;
    if outer_tag != 0x30 || !trailing.is_empty() {
        return Err("invalid_x509_cert_der");
    }

    let (tbs_tag, tbs_der, tbs_body, rest) =
        parse_der_tlv(cert_body).ok_or("invalid_x509_cert_der")?;
    if tbs_tag != 0x30 {
        return Err("invalid_x509_cert_der");
    }

    let (alg_tag, outer_alg_full, outer_alg_body, rest) =
        parse_der_tlv(rest).ok_or("invalid_x509_cert_der")?;
    if alg_tag != 0x30 {
        return Err("invalid_x509_cert_der");
    }

    let (sig_tag, _, sig_bits, rest) = parse_der_tlv(rest).ok_or("invalid_x509_cert_der")?;
    if sig_tag != 0x03 || !rest.is_empty() || sig_bits.len() < 2 || sig_bits[0] != 0x00 {
        return Err("invalid_x509_cert_der");
    }
    let signature = &sig_bits[1..];

    let (sig_alg_oid, sig_alg_params) = parse_algorithm_identifier(outer_alg_body)?;

    // Parse TBSCertificate fields.
    let mut cursor = tbs_body;
    // Optional explicit version [0] (tag 0xA0).
    let (t, _, v, after_first) = parse_der_tlv(cursor).ok_or("invalid_x509_cert_der")?;
    if t == 0xA0 {
        let (vt, _, vv, vrest) = parse_der_tlv(v).ok_or("invalid_x509_cert_der")?;
        if vt != 0x02 || !vrest.is_empty() || vv != [0x02] {
            return Err("unsupported_x509_version");
        }
        cursor = after_first;
    } else {
        return Err("unsupported_x509_version");
    }

    // serialNumber (INTEGER)
    let (ser_tag, _, _, cursor) = parse_der_tlv(cursor).ok_or("invalid_x509_cert_der")?;
    if ser_tag != 0x02 {
        return Err("invalid_x509_cert_der");
    }

    // signature (AlgorithmIdentifier) must match outer signatureAlgorithm
    let (tbs_alg_tag, tbs_alg_full, _, cursor) =
        parse_der_tlv(cursor).ok_or("invalid_x509_cert_der")?;
    if tbs_alg_tag != 0x30 || tbs_alg_full != outer_alg_full {
        return Err("x509_signature_algorithm_mismatch");
    }

    // issuer (Name SEQUENCE)
    let (iss_tag, issuer_der, _, cursor) = parse_der_tlv(cursor).ok_or("invalid_x509_cert_der")?;
    if iss_tag != 0x30 {
        return Err("invalid_x509_cert_der");
    }

    // validity (Validity SEQUENCE { notBefore, notAfter })
    let (val_tag, _, val_body, cursor) = parse_der_tlv(cursor).ok_or("invalid_x509_cert_der")?;
    if val_tag != 0x30 {
        return Err("invalid_x509_cert_der");
    }
    let (nb_tag, _, nb_val, val_rest) = parse_der_tlv(val_body).ok_or("invalid_x509_validity")?;
    let (na_tag, _, na_val, val_tail) = parse_der_tlv(val_rest).ok_or("invalid_x509_validity")?;
    if !val_tail.is_empty() {
        return Err("invalid_x509_validity");
    }
    let not_before_unix = parse_x509_time(nb_tag, nb_val)?;
    let not_after_unix = parse_x509_time(na_tag, na_val)?;

    // subject (Name SEQUENCE)
    let (sub_tag, subject_der, _, cursor) = parse_der_tlv(cursor).ok_or("invalid_x509_cert_der")?;
    if sub_tag != 0x30 {
        return Err("invalid_x509_cert_der");
    }

    // subjectPublicKeyInfo (SEQUENCE { algorithm, subjectPublicKey BIT STRING })
    let (spki_tag, _, spki_body, mut cursor) =
        parse_der_tlv(cursor).ok_or("invalid_x509_cert_der")?;
    if spki_tag != 0x30 {
        return Err("invalid_x509_cert_der");
    }
    let (spki_alg_tag, _, spki_alg_body, spki_rest) =
        parse_der_tlv(spki_body).ok_or("invalid_x509_spki")?;
    if spki_alg_tag != 0x30 {
        return Err("invalid_x509_spki");
    }
    let (spki_alg_oid, spki_alg_params) = parse_algorithm_identifier(spki_alg_body)?;
    let spki_param_oid = match spki_alg_params {
        Some(p) => match parse_der_tlv(p) {
            Some((0x06, _, oid, rem)) if rem.is_empty() => Some(oid),
            _ => None,
        },
        None => None,
    };
    let (pk_tag, _, pk_bits, spki_tail) = parse_der_tlv(spki_rest).ok_or("invalid_x509_spki")?;
    if pk_tag != 0x03 || !spki_tail.is_empty() || pk_bits.len() < 2 || pk_bits[0] != 0x00 {
        return Err("invalid_x509_spki");
    }
    let spki_pubkey = &pk_bits[1..];

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3].
    let mut is_ca = false;
    let mut key_cert_sign_disallowed = false;
    let mut amd_hwid: Option<&[u8]> = None;
    let mut amd_product_name: Option<&str> = None;
    let mut amd_bl_spl: Option<u8> = None;
    let mut amd_tee_spl: Option<u8> = None;
    let mut amd_snp_spl: Option<u8> = None;
    let mut amd_ucode_spl: Option<u8> = None;
    let mut amd_fmc_spl: Option<u8> = None;

    while !cursor.is_empty() {
        let (opt_tag, _, opt_val, next_cursor) =
            parse_der_tlv(cursor).ok_or("invalid_x509_cert_der")?;
        cursor = next_cursor;
        match opt_tag {
            0x81 | 0x82 => {}
            0xA3 => {
                let (exts_tag, _, mut exts_body, exts_tail) =
                    parse_der_tlv(opt_val).ok_or("invalid_x509_extensions")?;
                if exts_tag != 0x30 || !exts_tail.is_empty() {
                    return Err("invalid_x509_extensions");
                }
                while !exts_body.is_empty() {
                    let (ext_tag, _, ext_body, next_exts) =
                        parse_der_tlv(exts_body).ok_or("invalid_x509_extensions")?;
                    exts_body = next_exts;
                    if ext_tag != 0x30 {
                        return Err("invalid_x509_extensions");
                    }
                    let (oid_tag, _, ext_oid, ext_rest) =
                        parse_der_tlv(ext_body).ok_or("invalid_x509_extensions")?;
                    if oid_tag != 0x06 {
                        return Err("invalid_x509_extensions");
                    }
                    let (next_tag, _, next_val, after_next) =
                        parse_der_tlv(ext_rest).ok_or("invalid_x509_extensions")?;
                    let extn_value = if next_tag == 0x01 {
                        // critical BOOLEAN
                        let (val_tag, _, val_bytes, tail) =
                            parse_der_tlv(after_next).ok_or("invalid_x509_extensions")?;
                        if val_tag != 0x04 || !tail.is_empty() {
                            return Err("invalid_x509_extensions");
                        }
                        val_bytes
                    } else if next_tag == 0x04 && after_next.is_empty() {
                        next_val
                    } else {
                        return Err("invalid_x509_extensions");
                    };

                    if ext_oid == OID_BASIC_CONSTRAINTS {
                        is_ca = parse_basic_constraints_is_ca(extn_value)?;
                    } else if ext_oid == OID_KEY_USAGE {
                        key_cert_sign_disallowed = !parse_key_usage_allows_cert_sign(extn_value)?;
                    } else if ext_oid == OID_AMD_VCEK_HWID {
                        amd_hwid = Some(extn_value);
                    } else if ext_oid == OID_AMD_VCEK_PRODUCT_NAME {
                        amd_product_name = Some(parse_der_ascii_string(extn_value)?);
                    } else if ext_oid == OID_AMD_VCEK_BL_SPL {
                        amd_bl_spl = Some(parse_der_u8_integer(extn_value)?);
                    } else if ext_oid == OID_AMD_VCEK_TEE_SPL {
                        amd_tee_spl = Some(parse_der_u8_integer(extn_value)?);
                    } else if ext_oid == OID_AMD_VCEK_SNP_SPL {
                        amd_snp_spl = Some(parse_der_u8_integer(extn_value)?);
                    } else if ext_oid == OID_AMD_VCEK_UCODE_SPL {
                        amd_ucode_spl = Some(parse_der_u8_integer(extn_value)?);
                    } else if ext_oid == OID_AMD_VCEK_FMC_SPL {
                        amd_fmc_spl = Some(parse_der_u8_integer(extn_value)?);
                    }
                }
            }
            _ => return Err("invalid_x509_cert_der"),
        }
    }

    Ok(ParsedX509Cert {
        tbs_der,
        issuer_der,
        subject_der,
        not_before_unix,
        not_after_unix,
        spki_alg_oid,
        spki_param_oid,
        spki_pubkey,
        sig_alg_oid,
        sig_alg_params,
        signature,
        is_ca,
        key_cert_sign_disallowed,
        amd_hwid,
        amd_product_name,
        amd_bl_spl,
        amd_tee_spl,
        amd_snp_spl,
        amd_ucode_spl,
        amd_fmc_spl,
    })
}

fn parse_der_u8_integer(extn_value: &[u8]) -> Result<u8, &'static str> {
    let (tag, _, val, tail) = parse_der_tlv(extn_value).ok_or("invalid_x509_extensions")?;
    if tag != 0x02 || !tail.is_empty() {
        return Err("invalid_x509_extensions");
    }
    match val {
        [b] if *b <= 0x7F => Ok(*b),
        [0x00, b] if *b >= 0x80 => Ok(*b),
        _ => Err("invalid_x509_extensions"),
    }
}

fn parse_der_ascii_string(extn_value: &[u8]) -> Result<&str, &'static str> {
    let (tag, _, val, tail) = parse_der_tlv(extn_value).ok_or("invalid_x509_extensions")?;
    // Accept IA5String (0x16), UTF8String (0x0C), PrintableString (0x13).
    if !matches!(tag, 0x16 | 0x0C | 0x13) || !tail.is_empty() {
        return Err("invalid_x509_extensions");
    }
    std::str::from_utf8(val).map_err(|_| "invalid_x509_extensions")
}

fn parse_algorithm_identifier(body: &[u8]) -> Result<(&[u8], Option<&[u8]>), &'static str> {
    let (oid_tag, _, oid, rest) = parse_der_tlv(body).ok_or("invalid_x509_algorithm")?;
    if oid_tag != 0x06 {
        return Err("invalid_x509_algorithm");
    }
    if rest.is_empty() {
        return Ok((oid, None));
    }
    let (_, param_full, _, tail) = parse_der_tlv(rest).ok_or("invalid_x509_algorithm")?;
    if !tail.is_empty() {
        return Err("invalid_x509_algorithm");
    }
    Ok((oid, Some(param_full)))
}

fn parse_basic_constraints_is_ca(extn_value: &[u8]) -> Result<bool, &'static str> {
    let (seq_tag, _, body, tail) = parse_der_tlv(extn_value).ok_or("invalid_x509_extensions")?;
    if seq_tag != 0x30 || !tail.is_empty() {
        return Err("invalid_x509_extensions");
    }
    if body.is_empty() {
        return Ok(false);
    }
    let (first_tag, _, first_val, _) = parse_der_tlv(body).ok_or("invalid_x509_extensions")?;
    if first_tag == 0x01 {
        if first_val.len() != 1 {
            return Err("invalid_x509_extensions");
        }
        return Ok(first_val[0] == 0xFF);
    }
    Ok(false)
}

fn parse_key_usage_allows_cert_sign(extn_value: &[u8]) -> Result<bool, &'static str> {
    let (bit_tag, _, bits, tail) = parse_der_tlv(extn_value).ok_or("invalid_x509_extensions")?;
    if bit_tag != 0x03 || !tail.is_empty() || bits.len() < 2 {
        return Err("invalid_x509_extensions");
    }
    // keyCertSign is bit 5 (MSB-first => mask 0x04 in first octet).
    Ok((bits[1] & 0x04) != 0)
}

fn parse_x509_time(tag: u8, bytes: &[u8]) -> Result<u64, &'static str> {
    let s = std::str::from_utf8(bytes).map_err(|_| "invalid_x509_validity")?;
    if !s.ends_with('Z') {
        return Err("invalid_x509_validity");
    }
    let (year, rest) = match tag {
        0x17 if s.len() == 13 => {
            let yy: i64 = s[0..2].parse().map_err(|_| "invalid_x509_validity")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        0x18 if s.len() == 15 => {
            let yyyy: i64 = s[0..4].parse().map_err(|_| "invalid_x509_validity")?;
            (yyyy, &s[4..14])
        }
        _ => return Err("invalid_x509_validity"),
    };
    let month: u32 = rest[0..2].parse().map_err(|_| "invalid_x509_validity")?;
    let day: u32 = rest[2..4].parse().map_err(|_| "invalid_x509_validity")?;
    let hour: u32 = rest[4..6].parse().map_err(|_| "invalid_x509_validity")?;
    let min: u32 = rest[6..8].parse().map_err(|_| "invalid_x509_validity")?;
    let sec: u32 = rest[8..10].parse().map_err(|_| "invalid_x509_validity")?;
    civil_to_unix(year, month, day, hour, min, sec).ok_or("invalid_x509_validity")
}

fn civil_to_unix(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<u64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))?;
    u64::try_from(secs).ok()
}

fn resolve_rsassa_pss_algorithm(
    params: Option<&[u8]>,
) -> Result<&'static dyn VerificationAlgorithm, &'static str> {
    let Some(param_der) = params else {
        return Err("unsupported_rsassa_pss_params");
    };
    let (seq_tag, _, mut cursor, tail) =
        parse_der_tlv(param_der).ok_or("unsupported_rsassa_pss_params")?;
    if seq_tag != 0x30 || !tail.is_empty() {
        return Err("unsupported_rsassa_pss_params");
    }

    let mut hash_oid: Option<&[u8]> = None;
    let mut mgf1_hash_oid: Option<&[u8]> = None;
    let mut salt_len: Option<usize> = None;

    while !cursor.is_empty() {
        let (tag, _, val, next) = parse_der_tlv(cursor).ok_or("unsupported_rsassa_pss_params")?;
        cursor = next;
        match tag {
            0xA0 => {
                let (at, _, ab, atail) =
                    parse_der_tlv(val).ok_or("unsupported_rsassa_pss_params")?;
                if at != 0x30 || !atail.is_empty() {
                    return Err("unsupported_rsassa_pss_params");
                }
                let (oid, _) = parse_algorithm_identifier(ab)?;
                hash_oid = Some(oid);
            }
            0xA1 => {
                let (mt, _, mb, mtail) =
                    parse_der_tlv(val).ok_or("unsupported_rsassa_pss_params")?;
                if mt != 0x30 || !mtail.is_empty() {
                    return Err("unsupported_rsassa_pss_params");
                }
                let (mgf_oid, mgf_param) = parse_algorithm_identifier(mb)?;
                if mgf_oid != OID_MGF1 {
                    return Err("unsupported_rsassa_pss_params");
                }
                let Some(mp) = mgf_param else {
                    return Err("unsupported_rsassa_pss_params");
                };
                let (ht, _, hb, htail) =
                    parse_der_tlv(mp).ok_or("unsupported_rsassa_pss_params")?;
                if ht != 0x30 || !htail.is_empty() {
                    return Err("unsupported_rsassa_pss_params");
                }
                let (hoid, _) = parse_algorithm_identifier(hb)?;
                mgf1_hash_oid = Some(hoid);
            }
            0xA2 => {
                let (it, _, iv, itail) =
                    parse_der_tlv(val).ok_or("unsupported_rsassa_pss_params")?;
                if it != 0x02 || !itail.is_empty() || iv.is_empty() || iv.len() > 2 || iv[0] >= 0x80
                {
                    return Err("unsupported_rsassa_pss_params");
                }
                let mut n = 0usize;
                for &b in iv {
                    n = (n << 8) | (b as usize);
                }
                salt_len = Some(n);
            }
            0xA3 => {
                let (tt, _, tv, ttail) =
                    parse_der_tlv(val).ok_or("unsupported_rsassa_pss_params")?;
                if tt != 0x02 || !ttail.is_empty() || tv != [0x01] {
                    return Err("unsupported_rsassa_pss_params");
                }
            }
            _ => return Err("unsupported_rsassa_pss_params"),
        }
    }

    match (hash_oid, mgf1_hash_oid) {
        (Some(OID_SHA384), Some(OID_SHA384)) if salt_len.unwrap_or(48) == 48 => {
            Ok(&RSA_PSS_2048_8192_SHA384)
        }
        (Some(OID_SHA256), Some(OID_SHA256)) if salt_len.unwrap_or(32) == 32 => {
            Ok(&RSA_PSS_2048_8192_SHA256)
        }
        (Some(OID_SHA512), Some(OID_SHA512)) if salt_len.unwrap_or(64) == 64 => {
            Ok(&RSA_PSS_2048_8192_SHA512)
        }
        _ => Err("unsupported_rsassa_pss_params"),
    }
}

fn verify_x509_signature(
    subject: &ParsedX509Cert<'_>,
    issuer: &ParsedX509Cert<'_>,
) -> Result<(), &'static str> {
    let alg: &'static dyn VerificationAlgorithm = match subject.sig_alg_oid {
        OID_RSASSA_PSS => {
            if issuer.spki_alg_oid != OID_RSA_ENCRYPTION {
                return Err("x509_issuer_key_type_mismatch");
            }
            resolve_rsassa_pss_algorithm(subject.sig_alg_params)?
        }
        OID_SHA256_WITH_RSA => {
            if issuer.spki_alg_oid != OID_RSA_ENCRYPTION {
                return Err("x509_issuer_key_type_mismatch");
            }
            &RSA_PKCS1_2048_8192_SHA256
        }
        OID_SHA384_WITH_RSA => {
            if issuer.spki_alg_oid != OID_RSA_ENCRYPTION {
                return Err("x509_issuer_key_type_mismatch");
            }
            &RSA_PKCS1_2048_8192_SHA384
        }
        OID_SHA512_WITH_RSA => {
            if issuer.spki_alg_oid != OID_RSA_ENCRYPTION {
                return Err("x509_issuer_key_type_mismatch");
            }
            &RSA_PKCS1_2048_8192_SHA512
        }
        OID_ECDSA_WITH_SHA384 => {
            if issuer.spki_alg_oid != OID_EC_PUBLIC_KEY
                || issuer.spki_param_oid != Some(OID_SECP384R1)
            {
                return Err("x509_issuer_key_type_mismatch");
            }
            &ECDSA_P384_SHA384_ASN1
        }
        OID_ECDSA_WITH_SHA256 => {
            if issuer.spki_alg_oid != OID_EC_PUBLIC_KEY
                || issuer.spki_param_oid != Some(OID_SECP256R1)
            {
                return Err("x509_issuer_key_type_mismatch");
            }
            &ECDSA_P256_SHA256_ASN1
        }
        _ => return Err("unsupported_x509_signature_algorithm"),
    };

    UnparsedPublicKey::new(alg, issuer.spki_pubkey)
        .verify(subject.tbs_der, subject.signature)
        .map_err(|_| "x509_signature_invalid")
}

fn verify_amd_ark_ask_vcek_chain(
    ark_der: &[u8],
    ask_der: &[u8],
    vcek_der: &[u8],
    expected_chip: &[u8; 64],
    trusted_ark_sha256: &BTreeSet<[u8; 32]>,
    now_unix: u64,
) -> Result<ResolvedVcek, &'static str> {
    let ark_fp: [u8; 32] = Sha256::digest(ark_der).into();
    if !trusted_ark_sha256.contains(&ark_fp) {
        return Err("untrusted_sev_snp_ark");
    }

    let ark = parse_x509_der(ark_der)?;
    let ask = parse_x509_der(ask_der)?;
    let vcek = parse_x509_der(vcek_der)?;

    if !ark.is_ca || ark.key_cert_sign_disallowed || ark.issuer_der != ark.subject_der {
        return Err("invalid_sev_snp_ark_constraints");
    }
    if !ask.is_ca || ask.key_cert_sign_disallowed || ask.issuer_der != ark.subject_der {
        return Err("invalid_sev_snp_ask_constraints");
    }
    if vcek.is_ca || vcek.issuer_der != ask.subject_der {
        return Err("invalid_sev_snp_vcek_constraints");
    }

    for cert in [&ark, &ask, &vcek] {
        if now_unix < cert.not_before_unix || now_unix > cert.not_after_unix {
            return Err("expired_or_not_yet_valid_sev_snp_cert");
        }
    }

    verify_x509_signature(&ark, &ark).map_err(|_| "sev_snp_ark_self_signature_invalid")?;
    verify_x509_signature(&ask, &ark).map_err(|_| "sev_snp_ask_signature_invalid")?;
    verify_x509_signature(&vcek, &ask).map_err(|_| "sev_snp_vcek_cert_signature_invalid")?;

    // Verify AMD VCEK OID 1.3.6.1.4.1.3704.1.4 (hwID) matches report[416..480] CHIP_ID.
    let Some(hwid) = vcek.amd_hwid else {
        return Err("sev_snp_vcek_missing_hwid_extension");
    };
    let hwid_matches = if hwid.len() == 64 {
        bool::from(hwid.ct_eq(expected_chip))
    } else if hwid.len() == 8 {
        // AMD Turin VCEK encodes an 8-byte HWID prefix with 56 trailing zero bytes in CHIP_ID.
        bool::from(hwid.ct_eq(&expected_chip[..8])) && expected_chip[8..].iter().all(|&b| b == 0)
    } else {
        false
    };
    if !hwid_matches {
        return Err("sev_snp_vcek_hwid_mismatch");
    }

    // Extract strictly parsed P-384 uncompressed public key from VCEK SPKI.
    if vcek.spki_alg_oid != OID_EC_PUBLIC_KEY
        || vcek.spki_param_oid != Some(OID_SECP384R1)
        || vcek.spki_pubkey.len() != 97
        || vcek.spki_pubkey[0] != 0x04
    {
        return Err("invalid_vcek_p384_pubkey");
    }
    let mut arr = [0u8; 97];
    arr.copy_from_slice(vcek.spki_pubkey);
    let generation = detect_generation_from_ark_fp(&ark_fp).or_else(|| {
        vcek.amd_product_name
            .and_then(detect_generation_from_product_name)
    });
    Ok(ResolvedVcek {
        pubkey: arr,
        generation,
        vcek_spls: Some(VcekCertSplExtensions {
            bl_spl: vcek.amd_bl_spl,
            tee_spl: vcek.amd_tee_spl,
            snp_spl: vcek.amd_snp_spl,
            ucode_spl: vcek.amd_ucode_spl,
            fmc_spl: vcek.amd_fmc_spl,
        }),
    })
}

fn valid_node_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn decode_fixed_hex<const N: usize>(raw: &str) -> Result<[u8; N], &'static str> {
    let bytes = HEXLOWER_PERMISSIVE
        .decode(raw.trim().as_bytes())
        .map_err(|_| "malformed hex")?;
    if bytes.len() != N {
        return Err("unexpected hex length");
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::{
        frost_aggregate, frost_commit, frost_dkg_open_share, frost_keygen_dealer, frost_sign_share,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    };

    fn sign_ed25519_with_frost_1of1(
        seed_share: &elektrine_core::FrostKeyShare,
        msg: &[u8],
    ) -> [u8; 64] {
        let (nonce, com) = frost_commit(seed_share).unwrap();
        let coms = vec![com];
        let sh = frost_sign_share(seed_share, nonce, &coms, msg).unwrap();
        let mut vs = BTreeMap::new();
        vs.insert(1, seed_share.verifying_share_bytes());
        frost_aggregate(&seed_share.group_public_key_bytes(), &vs, &coms, msg, &[sh]).unwrap()
    }

    fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn der_name(cn: &str) -> Vec<u8> {
        let oid = der_wrap(0x06, &[0x55, 0x04, 0x03]); // commonName
        let val = der_wrap(0x0C, cn.as_bytes());
        let atv = der_wrap(0x30, &[oid, val].concat());
        let rdn = der_wrap(0x31, &atv);
        der_wrap(0x30, &rdn)
    }

    fn der_p384_spki(pubkey_sec1: &[u8]) -> Vec<u8> {
        let alg = der_wrap(
            0x30,
            &[
                der_wrap(0x06, OID_EC_PUBLIC_KEY),
                der_wrap(0x06, OID_SECP384R1),
            ]
            .concat(),
        );
        let mut bits = vec![0x00];
        bits.extend_from_slice(pubkey_sec1);
        der_wrap(0x30, &[alg, der_wrap(0x03, &bits)].concat())
    }

    fn der_u8_int(val: u8) -> Vec<u8> {
        if val <= 0x7F {
            der_wrap(0x02, &[val])
        } else {
            der_wrap(0x02, &[0x00, val])
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_test_p384_cert_with_spls(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        subject_pub: &[u8],
        signer_kp: &EcdsaKeyPair,
        is_ca: bool,
        hwid: Option<&[u8]>,
        product_name: Option<&str>,
        spls: Option<(u8, u8, u8, u8, Option<u8>)>,
        rng: &SystemRandom,
    ) -> Vec<u8> {
        let version = der_wrap(0xA0, &der_wrap(0x02, &[0x02]));
        let serial_der = der_wrap(0x02, &[serial]);
        let sig_alg = der_wrap(0x30, &der_wrap(0x06, OID_ECDSA_WITH_SHA384));
        let issuer = der_name(issuer_cn);
        let validity = der_wrap(
            0x30,
            &[
                der_wrap(0x18, b"20200101000000Z"),
                der_wrap(0x18, b"20350101000000Z"),
            ]
            .concat(),
        );
        let subject = der_name(subject_cn);
        let spki = der_p384_spki(subject_pub);

        let mut exts = Vec::new();
        let bc_val = if is_ca {
            der_wrap(0x30, &der_wrap(0x01, &[0xFF]))
        } else {
            der_wrap(0x30, &[])
        };
        exts.extend_from_slice(&der_wrap(
            0x30,
            &[
                der_wrap(0x06, OID_BASIC_CONSTRAINTS),
                der_wrap(0x01, &[0xFF]),
                der_wrap(0x04, &bc_val),
            ]
            .concat(),
        ));
        if let Some(hw) = hwid {
            exts.extend_from_slice(&der_wrap(
                0x30,
                &[der_wrap(0x06, OID_AMD_VCEK_HWID), der_wrap(0x04, hw)].concat(),
            ));
        }
        if let Some(prod) = product_name {
            let prod_val = der_wrap(0x16, prod.as_bytes());
            exts.extend_from_slice(&der_wrap(
                0x30,
                &[
                    der_wrap(0x06, OID_AMD_VCEK_PRODUCT_NAME),
                    der_wrap(0x04, &prod_val),
                ]
                .concat(),
            ));
        }
        if let Some((bl, tee, snp, ucode, fmc)) = spls {
            for (oid, val) in [
                (OID_AMD_VCEK_BL_SPL, bl),
                (OID_AMD_VCEK_TEE_SPL, tee),
                (OID_AMD_VCEK_SNP_SPL, snp),
                (OID_AMD_VCEK_UCODE_SPL, ucode),
            ] {
                let encoded = der_u8_int(val);
                exts.extend_from_slice(&der_wrap(
                    0x30,
                    &[der_wrap(0x06, oid), der_wrap(0x04, &encoded)].concat(),
                ));
            }
            if let Some(fmc_val) = fmc {
                let encoded = der_u8_int(fmc_val);
                exts.extend_from_slice(&der_wrap(
                    0x30,
                    &[
                        der_wrap(0x06, OID_AMD_VCEK_FMC_SPL),
                        der_wrap(0x04, &encoded),
                    ]
                    .concat(),
                ));
            }
        }
        let exts_seq = der_wrap(0xA3, &der_wrap(0x30, &exts));

        let tbs_body = [
            version,
            serial_der,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
            exts_seq,
        ]
        .concat();
        let tbs = der_wrap(0x30, &tbs_body);
        let sig = signer_kp.sign(rng, &tbs).unwrap();
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(sig.as_ref());
        der_wrap(0x30, &[tbs, sig_alg, der_wrap(0x03, &sig_bits)].concat())
    }

    fn build_test_p384_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        subject_pub: &[u8],
        signer_kp: &EcdsaKeyPair,
        is_ca: bool,
        hwid: Option<&[u8]>,
        rng: &SystemRandom,
    ) -> Vec<u8> {
        let spls = if is_ca {
            None
        } else {
            Some((4, 0, 29, 222, None))
        };
        let prod = if is_ca { None } else { Some("Milan-B0") };
        build_test_p384_cert_with_spls(
            serial,
            issuer_cn,
            subject_cn,
            subject_pub,
            signer_kp,
            is_ca,
            hwid,
            prod,
            spls,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_signed_sev_report_with_tcb(
        vcek_kp: &EcdsaKeyPair,
        node_id: &str,
        boot_pk_hex: &str,
        x25519_pk_hex: &str,
        meas: &[u8; 48],
        chip: &[u8; 64],
        reported_tcb: [u8; 8],
        current_tcb: [u8; 8],
        committed_tcb: [u8; 8],
        launch_tcb: [u8; 8],
        rng: &SystemRandom,
    ) -> [u8; 1184] {
        let mut report = [0u8; 1184];
        report[0..4].copy_from_slice(&3u32.to_le_bytes());
        report[8..16].copy_from_slice(&0u64.to_le_bytes());
        report[48..52].copy_from_slice(&0u32.to_le_bytes());
        report[REPORT_CURRENT_TCB_OFFSET..REPORT_CURRENT_TCB_OFFSET + 8]
            .copy_from_slice(&current_tcb);

        let mut hasher = Sha512::new();
        hasher.update(b"elektrine-boot-gate-v1\0");
        hasher.update(node_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(boot_pk_hex.as_bytes());
        hasher.update(b"\0");
        hasher.update(x25519_pk_hex.as_bytes());
        report[80..144].copy_from_slice(&hasher.finalize());
        report[144..192].copy_from_slice(meas);
        report[REPORT_REPORTED_TCB_OFFSET..REPORT_REPORTED_TCB_OFFSET + 8]
            .copy_from_slice(&reported_tcb);
        // Milan CPUID (family 25, model 1)
        report[REPORT_CPUID_FAM_ID_OFFSET] = 25;
        report[REPORT_CPUID_MOD_ID_OFFSET] = 1;
        report[416..480].copy_from_slice(chip);
        report[REPORT_COMMITTED_TCB_OFFSET..REPORT_COMMITTED_TCB_OFFSET + 8]
            .copy_from_slice(&committed_tcb);
        report[REPORT_LAUNCH_TCB_OFFSET..REPORT_LAUNCH_TCB_OFFSET + 8].copy_from_slice(&launch_tcb);

        let sig = vcek_kp.sign(rng, &report[0..672]).unwrap();
        let sig_bytes = sig.as_ref();
        for i in 0..48 {
            report[672 + i] = sig_bytes[47 - i];
            report[744 + i] = sig_bytes[95 - i];
        }
        report
    }

    fn build_signed_sev_report(
        vcek_kp: &EcdsaKeyPair,
        node_id: &str,
        boot_pk_hex: &str,
        x25519_pk_hex: &str,
        meas: &[u8; 48],
        chip: &[u8; 64],
        rng: &SystemRandom,
    ) -> [u8; 1184] {
        // CVE-2024-56161 safe Milan TCB: bl=4, tee=0, snp=29, ucode=222
        let safe_milan_tcb = [4, 0, 0, 0, 0, 0, 29, 222];
        build_signed_sev_report_with_tcb(
            vcek_kp,
            node_id,
            boot_pk_hex,
            x25519_pk_hex,
            meas,
            chip,
            safe_milan_tcb,
            safe_milan_tcb,
            safe_milan_tcb,
            safe_milan_tcb,
            rng,
        )
    }

    #[test]
    fn monarch_boot_gate_authorizes_valid_ticket_and_quarantines_unexpected_reboot_or_chip_swap() {
        let op = frost_keygen_dealer(1, 1).unwrap();
        let op_share = &op.key_shares[0];
        // Explicit dev override disables SEV report requirement to test ticket/CHIP_ID invariants in isolation.
        let gate = MonarchBootGateState::new(Some(op.group_public_key), None)
            .with_require_sev_report(false);

        let unseal_half = [0x42u8; 32];
        let chip_a = HEXLOWER.encode(&[0x11u8; 64]);
        let chip_b = HEXLOWER.encode(&[0x22u8; 64]);
        let meas = HEXLOWER.encode(&[0xAAu8; 48]);
        let node_key = "per-node-secret-nl-edge-01";

        // 1. Register node with Half 2, pinned CHIP_ID, and per-node API key.
        let mut reg_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "unseal_half_hex": HEXLOWER.encode(&unseal_half),
            "pinned_chip_id_hex": chip_a,
            "expected_measurement_hex": meas,
            "node_api_key": node_key,
        }))
        .unwrap();
        assert_eq!(gate.handle_register(&mut reg_body, true).0, 200);

        // 2. Authorized boot with fresh operator-signed ticket succeeds and delivers sealed Half 2.
        let enclave_x25519 = FrostDkgTransportKeypair::generate().unwrap();
        let boot_key_ceremony = frost_keygen_dealer(1, 1).unwrap();
        let boot_pk_hex = HEXLOWER.encode(&boot_key_ceremony.group_public_key);
        let nonce_hex = HEXLOWER.encode(&[0x77u8; 16]);
        let expires_at = unix_now_secs() + 300;
        let ticket_msg = MonarchBootGateState::canonical_boot_ticket_payload(
            "nl-edge-01",
            &meas,
            &chip_a,
            &nonce_hex,
            expires_at,
        );
        let ticket_sig = sign_ed25519_with_frost_1of1(op_share, ticket_msg.as_bytes());

        let mut unseal_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_a,
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x25519.public_key_bytes()),
            "node_api_key": node_key,
            "ticket": {
                "nonce_hex": nonce_hex,
                "expires_at": expires_at,
                "signature_hex": HEXLOWER.encode(&ticket_sig),
            }
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut unseal_body);
        assert_eq!(st, 200);
        assert_eq!(resp["action"], "unseal");

        let monarch_x =
            decode_fixed_hex::<32>(resp["monarch_x25519_pubkey_hex"].as_str().unwrap()).unwrap();
        let aead_n = decode_fixed_hex::<24>(resp["nonce_hex"].as_str().unwrap()).unwrap();
        let ct = decode_fixed_hex::<48>(resp["sealed_unseal_half_hex"].as_str().unwrap()).unwrap();
        let opened = frost_dkg_open_share(
            &enclave_x25519,
            &monarch_x,
            "boot_gate:nl-edge-01",
            0,
            1,
            &aead_n,
            &ct,
        )
        .unwrap();
        assert_eq!(*opened, unseal_half);

        // 3. Replaying the exact same ticket from the authenticated node fails closed and quarantines.
        let mut replay_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_a,
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x25519.public_key_bytes()),
            "node_api_key": node_key,
            "ticket": {
                "nonce_hex": nonce_hex,
                "expires_at": expires_at,
                "signature_hex": HEXLOWER.encode(&ticket_sig),
            }
        }))
        .unwrap();
        let (rst, rresp) = gate.handle_unseal(&mut replay_body);
        assert_eq!(rst, 403);
        assert_eq!(rresp["quarantined"], true);
        assert_eq!(rresp["action"], "halt");

        // 4. Unexpected reboot without a boot ticket from authenticated node quarantines & halts.
        let mut bare_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_a,
            "boot_pubkey_hex": HEXLOWER.encode(&[0x99u8; 32]),
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x25519.public_key_bytes()),
            "node_api_key": node_key,
        }))
        .unwrap();
        let (bst, bresp) = gate.handle_unseal(&mut bare_body);
        assert_eq!(bst, 403);
        assert_eq!(bresp["reason"], "unexpected_reboot_without_boot_ticket");

        // 5. CHIP_ID swap from authenticated node quarantines immediately.
        let mut chip_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_b,
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x25519.public_key_bytes()),
            "node_api_key": node_key,
        }))
        .unwrap();
        let (cst, cresp) = gate.handle_unseal(&mut chip_body);
        assert_eq!(cst, 403);
        assert_eq!(cresp["reason"], "chip_id_mismatch");

        // 6. Boot Transparency Log recorded all 4 events in an intact SHA-256 hash chain.
        let (lst, lresp) = gate.handle_boot_log();
        assert_eq!(lst, 200);
        let entries = lresp["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["event"], "authorized_boot");
        assert_eq!(entries[1]["event"], "quarantined");
        assert_eq!(entries[2]["event"], "quarantined");
        assert_eq!(entries[3]["event"], "quarantined");
        let mut expected_prev = "0".repeat(64);
        for e in entries {
            assert_eq!(e["prev_hash_hex"].as_str().unwrap(), expected_prev);
            let recomputed = MonarchBootGateState::compute_boot_log_entry_hash(
                e["seq"].as_u64().unwrap(),
                e["prev_hash_hex"].as_str().unwrap(),
                e["event"].as_str().unwrap(),
                e["node_id"].as_str().unwrap(),
                e["measurement_hex"].as_str().unwrap(),
                e["chip_id_sha256_hex"].as_str().unwrap(),
                e["boot_pubkey_hex"].as_str().unwrap(),
                e["reason"].as_str().unwrap(),
                e["timestamp_unix"].as_u64().unwrap(),
            );
            assert_eq!(e["entry_hash_hex"].as_str().unwrap(), recomputed);
            expected_prev = recomputed;
        }
    }

    #[test]
    fn monarch_boot_gate_observe_mode_requires_sev_report_and_blocks_unverified_half2_theft() {
        let rng = SystemRandom::new();
        let vcek_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let vcek_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, vcek_pkcs8.as_ref(), &rng)
                .unwrap();
        let vcek_pub_b64 = BASE64.encode(vcek_kp.public_key().as_ref());

        let op = frost_keygen_dealer(1, 1).unwrap();
        // Default Observe mode MUST still require SEV-SNP report.
        let gate = MonarchBootGateState::new_with_mode(
            Some(op.group_public_key),
            None,
            BootGateEnforcementMode::Observe,
        );
        let unseal_half = [0x99u8; 32];
        let chip_a = [0x33u8; 64];
        let chip_b = [0x44u8; 64];
        let meas_good = [0xBBu8; 48];
        let meas_bad = [0xCCu8; 48];

        let mut reg = serde_json::to_vec(&json!({
            "node_id": "ca-edge-01",
            "unseal_half_hex": HEXLOWER.encode(&unseal_half),
            "pinned_chip_id_hex": HEXLOWER.encode(&chip_a),
            "pinned_vcek_pubkey_sec1_b64": vcek_pub_b64,
            "expected_measurement_hex": HEXLOWER.encode(&meas_good),
        }))
        .unwrap();
        assert_eq!(gate.handle_register(&mut reg, true).0, 200);

        // 1. Missing SEV-SNP report in Observe mode MUST be rejected (403) without releasing Half 2
        //    or overwriting active_boot_pubkey_hex!
        let attacker_x = FrostDkgTransportKeypair::generate().unwrap();
        let mut missing_sev = serde_json::to_vec(&json!({
            "node_id": "ca-edge-01",
            "measurement_hex": HEXLOWER.encode(&meas_good),
            "chip_id_hex": HEXLOWER.encode(&chip_a),
            "boot_pubkey_hex": HEXLOWER.encode(&[0xEEu8; 32]),
            "x25519_pubkey_hex": HEXLOWER.encode(&attacker_x.public_key_bytes()),
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut missing_sev);
        assert_eq!(st, 403);
        assert_eq!(resp["reason"], "missing_sev_snp_report");
        assert!(resp.get("sealed_unseal_half_hex").is_none());
        let (_, status_json) = gate.handle_status();
        assert!(status_json["nodes"][0]["active_boot_pubkey_hex"].is_null());

        // 2. Mismatched measurement (even with valid VCEK signature) in Observe mode MUST fail closed
        //    without releasing Half 2 or overwriting active_boot_pubkey_hex!
        let bad_boot_pk = HEXLOWER.encode(&[0xDDu8; 32]);
        let bad_x_hex = HEXLOWER.encode(&attacker_x.public_key_bytes());
        let bad_meas_report = build_signed_sev_report(
            &vcek_kp,
            "ca-edge-01",
            &bad_boot_pk,
            &bad_x_hex,
            &meas_bad,
            &chip_a,
            &rng,
        );
        let mut mismatch_req = serde_json::to_vec(&json!({
            "node_id": "ca-edge-01",
            "measurement_hex": HEXLOWER.encode(&meas_bad),
            "chip_id_hex": HEXLOWER.encode(&chip_a),
            "boot_pubkey_hex": bad_boot_pk,
            "x25519_pubkey_hex": bad_x_hex,
            "sev_snp_report_b64": BASE64.encode(&bad_meas_report),
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut mismatch_req);
        assert_eq!(st, 403);
        assert_eq!(resp["reason"], "measurement_mismatch");
        assert!(resp.get("sealed_unseal_half_hex").is_none());
        let (_, status_json) = gate.handle_status();
        assert!(status_json["nodes"][0]["active_boot_pubkey_hex"].is_null());

        // 3. Mismatched chip_id in Observe mode MUST fail closed without releasing Half 2.
        let bad_chip_report = build_signed_sev_report(
            &vcek_kp,
            "ca-edge-01",
            &bad_boot_pk,
            &bad_x_hex,
            &meas_good,
            &chip_b,
            &rng,
        );
        let mut chip_mismatch_req = serde_json::to_vec(&json!({
            "node_id": "ca-edge-01",
            "measurement_hex": HEXLOWER.encode(&meas_good),
            "chip_id_hex": HEXLOWER.encode(&chip_b),
            "boot_pubkey_hex": bad_boot_pk,
            "x25519_pubkey_hex": bad_x_hex,
            "sev_snp_report_b64": BASE64.encode(&bad_chip_report),
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut chip_mismatch_req);
        assert_eq!(st, 403);
        assert_eq!(resp["reason"], "chip_id_mismatch");
        assert!(resp.get("sealed_unseal_half_hex").is_none());

        // 4. Legitimate verified hardware blade rebooting without a ticket in Observe mode
        //    (valid SEV-SNP report + matching chip + matching measurement) succeeds, logs
        //    `unplanned_reboot_observed`, and does NOT quarantine.
        let real_enclave_x = FrostDkgTransportKeypair::generate().unwrap();
        let real_x_hex = HEXLOWER.encode(&real_enclave_x.public_key_bytes());
        let real_boot_pk = HEXLOWER.encode(&[0x77u8; 32]);
        let real_report = build_signed_sev_report(
            &vcek_kp,
            "ca-edge-01",
            &real_boot_pk,
            &real_x_hex,
            &meas_good,
            &chip_a,
            &rng,
        );
        let mut verified_bare = serde_json::to_vec(&json!({
            "node_id": "ca-edge-01",
            "measurement_hex": HEXLOWER.encode(&meas_good),
            "chip_id_hex": HEXLOWER.encode(&chip_a),
            "boot_pubkey_hex": real_boot_pk,
            "x25519_pubkey_hex": real_x_hex,
            "sev_snp_report_b64": BASE64.encode(&real_report),
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut verified_bare);
        assert_eq!(st, 200);
        assert_eq!(resp["action"], "unseal");
        assert_eq!(resp["enforcement_mode"], "observe");
        assert_eq!(resp["sev_snp_verified"], true);
        assert_eq!(resp["warning"], "unexpected_reboot_without_boot_ticket");
        assert!(!gate.is_node_quarantined("ca-edge-01"));

        // 5. Even when require_sev_report is explicitly disabled in Observe mode, an unverified
        //    caller without node_api_key STILL cannot steal Half 2 or overwrite active_boot_pubkey_hex!
        let gate_no_sev = MonarchBootGateState::new_with_mode(
            Some(op.group_public_key),
            None,
            BootGateEnforcementMode::Observe,
        )
        .with_require_sev_report(false);
        let mut reg2 = serde_json::to_vec(&json!({
            "node_id": "ca-edge-02",
            "unseal_half_hex": HEXLOWER.encode(&unseal_half),
        }))
        .unwrap();
        assert_eq!(gate_no_sev.handle_register(&mut reg2, true).0, 200);
        let mut unverified_bare = serde_json::to_vec(&json!({
            "node_id": "ca-edge-02",
            "measurement_hex": HEXLOWER.encode(&meas_good),
            "chip_id_hex": HEXLOWER.encode(&chip_a),
            "boot_pubkey_hex": bad_boot_pk,
            "x25519_pubkey_hex": bad_x_hex,
        }))
        .unwrap();
        let (st, resp) = gate_no_sev.handle_unseal(&mut unverified_bare);
        assert_eq!(st, 403);
        assert!(resp.get("sealed_unseal_half_hex").is_none());
        let (_, status2) = gate_no_sev.handle_status();
        assert!(status2["nodes"][0]["active_boot_pubkey_hex"].is_null());
        assert!(status2["nodes"][0]["pinned_chip_id_hex"].is_null());
    }

    #[test]
    fn monarch_boot_gate_enforces_sev_report_by_default_rejects_unverified_vcek_and_verifies_ark_ask_vcek_chain()
     {
        let rng = SystemRandom::new();
        let ark_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let ark_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, ark_pkcs8.as_ref(), &rng)
                .unwrap();
        let ask_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let ask_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, ask_pkcs8.as_ref(), &rng)
                .unwrap();
        let vcek_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let vcek_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, vcek_pkcs8.as_ref(), &rng)
                .unwrap();

        let node_id = "bg-mx-01";
        let meas = [0xAAu8; 48];
        let chip = [0x11u8; 64];
        let wrong_chip = [0x22u8; 64];

        let ark_der = build_test_p384_cert(
            1,
            "AMD-ARK-Test",
            "AMD-ARK-Test",
            ark_kp.public_key().as_ref(),
            &ark_kp,
            true,
            None,
            &rng,
        );
        let ask_der = build_test_p384_cert(
            2,
            "AMD-ARK-Test",
            "AMD-ASK-Test",
            ask_kp.public_key().as_ref(),
            &ark_kp,
            true,
            None,
            &rng,
        );
        let vcek_der = build_test_p384_cert(
            3,
            "AMD-ASK-Test",
            "AMD-VCEK-Test",
            vcek_kp.public_key().as_ref(),
            &ask_kp,
            false,
            Some(&chip),
            &rng,
        );
        let ark_fp: [u8; 32] = Sha256::digest(&ark_der).into();

        let op = frost_keygen_dealer(1, 1).unwrap();
        let op_share = &op.key_shares[0];
        // Default Enforce mode MUST require SEV-SNP report.
        let gate = MonarchBootGateState::new(Some(op.group_public_key), None)
            .with_extra_trusted_ark_sha256(ark_fp);

        let mut reg = serde_json::to_vec(&json!({
            "node_id": node_id,
            "unseal_half_hex": HEXLOWER.encode(&[0x55u8; 32]),
            "expected_measurement_hex": HEXLOWER.encode(&meas),
        }))
        .unwrap();
        assert_eq!(gate.handle_register(&mut reg, true).0, 200);

        let enclave_x = FrostDkgTransportKeypair::generate().unwrap();
        let x25519_pk_hex = HEXLOWER.encode(&enclave_x.public_key_bytes());
        let boot_kp = frost_keygen_dealer(1, 1).unwrap();
        let boot_pk_hex = HEXLOWER.encode(&boot_kp.group_public_key);
        let nonce_hex = HEXLOWER.encode(&[0x88u8; 16]);
        let expires_at = unix_now_secs() + 300;
        let ticket_msg = MonarchBootGateState::canonical_boot_ticket_payload(
            node_id,
            &HEXLOWER.encode(&meas),
            &HEXLOWER.encode(&chip),
            &nonce_hex,
            expires_at,
        );
        let ticket_sig = sign_ed25519_with_frost_1of1(op_share, ticket_msg.as_bytes());

        // 1. Missing SEV-SNP report MUST fail closed by default in Enforce mode AND log to Boot Transparency Log.
        let mut missing_sev = serde_json::to_vec(&json!({
            "node_id": node_id,
            "measurement_hex": HEXLOWER.encode(&meas),
            "chip_id_hex": HEXLOWER.encode(&chip),
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": x25519_pk_hex,
            "ticket": {
                "nonce_hex": nonce_hex,
                "expires_at": expires_at,
                "signature_hex": HEXLOWER.encode(&ticket_sig),
            }
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut missing_sev);
        assert_eq!(st, 403);
        assert_eq!(resp["reason"], "missing_sev_snp_report");
        assert_eq!(resp["boot_log_seq"], 1);

        // 2. Caller-supplied raw `vcek_pubkey_sec1_b64` without admin pin or cert chain MUST fail closed (`unverified_sev_snp_vcek`).
        let report = build_signed_sev_report(
            &vcek_kp,
            node_id,
            &boot_pk_hex,
            &x25519_pk_hex,
            &meas,
            &chip,
            &rng,
        );
        let report_b64 = BASE64.encode(&report);
        let mut raw_vcek_attack = serde_json::to_vec(&json!({
            "node_id": node_id,
            "measurement_hex": HEXLOWER.encode(&meas),
            "chip_id_hex": HEXLOWER.encode(&chip),
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": x25519_pk_hex,
            "sev_snp_report_b64": report_b64,
            "vcek_pubkey_sec1_b64": BASE64.encode(vcek_kp.public_key().as_ref()),
            "ticket": {
                "nonce_hex": nonce_hex,
                "expires_at": expires_at,
                "signature_hex": HEXLOWER.encode(&ticket_sig),
            }
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut raw_vcek_attack);
        assert_eq!(st, 403);
        assert_eq!(resp["reason"], "unverified_sev_snp_vcek");
        assert_eq!(resp["boot_log_seq"], 2);

        // 3. Untrusted ARK (without registering ark_fp) fails closed.
        let strict_roots = default_trusted_amd_ark_sha256();
        assert_eq!(
            MonarchBootGateState::verify_boot_sev_snp_report_with_roots(
                &report_b64,
                node_id,
                &boot_pk_hex,
                &x25519_pk_hex,
                &meas,
                &chip,
                None,
                Some(&BASE64.encode(&vcek_der)),
                Some(&BASE64.encode(&ask_der)),
                Some(&BASE64.encode(&ark_der)),
                None,
                &strict_roots,
                unix_now_secs(),
            ),
            Err("untrusted_sev_snp_ark")
        );

        // 4. Mismatched HWID extension fails closed.
        let bad_hwid_vcek = build_test_p384_cert(
            4,
            "AMD-ASK-Test",
            "AMD-VCEK-Bad",
            vcek_kp.public_key().as_ref(),
            &ask_kp,
            false,
            Some(&wrong_chip),
            &rng,
        );
        let mut test_roots = default_trusted_amd_ark_sha256();
        test_roots.insert(ark_fp);
        assert_eq!(
            MonarchBootGateState::verify_boot_sev_snp_report_with_roots(
                &report_b64,
                node_id,
                &boot_pk_hex,
                &x25519_pk_hex,
                &meas,
                &chip,
                None,
                Some(&BASE64.encode(&bad_hwid_vcek)),
                Some(&BASE64.encode(&ask_der)),
                Some(&BASE64.encode(&ark_der)),
                None,
                &test_roots,
                unix_now_secs(),
            ),
            Err("sev_snp_vcek_hwid_mismatch")
        );

        // 5. Full valid ARK -> ASK -> VCEK chain + matching HWID + valid ticket succeeds AND pins CHIP_ID!
        let mut valid_unseal = serde_json::to_vec(&json!({
            "node_id": node_id,
            "measurement_hex": HEXLOWER.encode(&meas),
            "chip_id_hex": HEXLOWER.encode(&chip),
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": x25519_pk_hex,
            "sev_snp_report_b64": report_b64,
            "vcek_cert_der_b64": BASE64.encode(&vcek_der),
            "ask_cert_der_b64": BASE64.encode(&ask_der),
            "ark_cert_der_b64": BASE64.encode(&ark_der),
            "ticket": {
                "nonce_hex": nonce_hex,
                "expires_at": expires_at,
                "signature_hex": HEXLOWER.encode(&ticket_sig),
            }
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut valid_unseal);
        assert_eq!(st, 200);
        assert_eq!(resp["sev_snp_verified"], true);

        let (_, status_json) = gate.handle_status();
        assert_eq!(
            status_json["nodes"][0]["pinned_chip_id_hex"]
                .as_str()
                .unwrap(),
            HEXLOWER.encode(&chip)
        );

        // 6. Boot Transparency Log recorded both SEV-SNP failures and the authorized boot.
        let (_, log_json) = gate.handle_boot_log();
        let entries = log_json["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["event"], "sev_snp_verification_failed");
        assert_eq!(entries[1]["event"], "sev_snp_verification_failed");
        assert_eq!(entries[2]["event"], "authorized_boot");
    }

    #[test]
    fn monarch_boot_gate_verifies_sev_snp_report_pinned_vcek_and_rejects_tampering() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let vcek_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let vcek_pub_b64 = BASE64.encode(vcek_kp.public_key().as_ref());

        let node_id = "bg-mx-01";
        let boot_pk_hex = HEXLOWER.encode(&[0x55u8; 32]);
        let x25519_pk_hex = HEXLOWER.encode(&[0x66u8; 32]);
        let meas = [0xAAu8; 48];
        let chip = [0x11u8; 64];

        let report = build_signed_sev_report(
            &vcek_kp,
            node_id,
            &boot_pk_hex,
            &x25519_pk_hex,
            &meas,
            &chip,
            &rng,
        );
        let report_b64 = BASE64.encode(&report);

        assert!(
            MonarchBootGateState::verify_boot_sev_snp_report(
                &report_b64,
                node_id,
                &boot_pk_hex,
                &x25519_pk_hex,
                &meas,
                &chip,
                Some(&vcek_pub_b64),
                None,
                None,
                None,
                None,
            )
            .is_ok()
        );

        // Flipping a single signed byte inside the report MUST fail VCEK P-384 verification.
        let mut tampered = report;
        tampered[200] ^= 0x01;
        let tampered_b64 = BASE64.encode(&tampered);
        assert_eq!(
            MonarchBootGateState::verify_boot_sev_snp_report(
                &tampered_b64,
                node_id,
                &boot_pk_hex,
                &x25519_pk_hex,
                &meas,
                &chip,
                Some(&vcek_pub_b64),
                None,
                None,
                None,
                None,
            ),
            Err("sev_snp_vcek_p384_signature_invalid")
        );
    }

    #[test]
    fn monarch_boot_gate_heartbeat_prevents_cross_node_quarantine_dos() {
        let op = frost_keygen_dealer(1, 1).unwrap();
        let op_share = &op.key_shares[0];
        let gate = MonarchBootGateState::new(Some(op.group_public_key), None)
            .with_require_sev_report(false);

        let node_id = "nl-edge-01";
        let chip_a = HEXLOWER.encode(&[0x11u8; 64]);
        let meas = HEXLOWER.encode(&[0xAAu8; 48]);
        let node_key = "per-node-secret-key-nl-edge-01";

        let mut reg = serde_json::to_vec(&json!({
            "node_id": node_id,
            "unseal_half_hex": HEXLOWER.encode(&[0x42u8; 32]),
            "pinned_chip_id_hex": chip_a,
            "node_api_key": node_key,
        }))
        .unwrap();
        assert_eq!(gate.handle_register(&mut reg, true).0, 200);

        let enclave_x = FrostDkgTransportKeypair::generate().unwrap();
        let boot_kp = frost_keygen_dealer(1, 1).unwrap();
        let boot_share = &boot_kp.key_shares[0];
        let boot_pk_hex = HEXLOWER.encode(&boot_kp.group_public_key);
        let nonce_hex = HEXLOWER.encode(&[0x33u8; 16]);
        let expires_at = unix_now_secs() + 300;
        let ticket_msg = MonarchBootGateState::canonical_boot_ticket_payload(
            node_id, &meas, &chip_a, &nonce_hex, expires_at,
        );
        let ticket_sig = sign_ed25519_with_frost_1of1(op_share, ticket_msg.as_bytes());
        let mut unseal = serde_json::to_vec(&json!({
            "node_id": node_id,
            "measurement_hex": meas,
            "chip_id_hex": chip_a,
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x.public_key_bytes()),
            "node_api_key": node_key,
            "ticket": {
                "nonce_hex": nonce_hex,
                "expires_at": expires_at,
                "signature_hex": HEXLOWER.encode(&ticket_sig),
            }
        }))
        .unwrap();
        assert_eq!(gate.handle_unseal(&mut unseal).0, 200);

        let now = unix_now_secs();
        let beacon = "epoch-1";

        // 1. Bogus signature with wrong boot_pubkey_hex MUST return 401 and NOT quarantine.
        let mut bogus_hb = serde_json::to_vec(&json!({
            "node_id": node_id,
            "timestamp": now,
            "epoch_beacon": beacon,
            "boot_pubkey_hex": HEXLOWER.encode(&[0xEEu8; 32]),
            "signature_hex": HEXLOWER.encode(&[0x00u8; 64]),
        }))
        .unwrap();
        assert_eq!(gate.handle_heartbeat(&mut bogus_hb).0, 401);
        assert!(!gate.is_node_quarantined(node_id));

        // 2. Self-signed heartbeat from a DIFFERENT attacker keypair without node_api_key MUST return 401 and NOT quarantine.
        let attacker_kp = frost_keygen_dealer(1, 1).unwrap();
        let hb_payload = MonarchBootGateState::canonical_heartbeat_payload(node_id, now, beacon);
        let attacker_sig =
            sign_ed25519_with_frost_1of1(&attacker_kp.key_shares[0], hb_payload.as_bytes());
        let mut dos_hb = serde_json::to_vec(&json!({
            "node_id": node_id,
            "timestamp": now,
            "epoch_beacon": beacon,
            "boot_pubkey_hex": HEXLOWER.encode(&attacker_kp.group_public_key),
            "signature_hex": HEXLOWER.encode(&attacker_sig),
        }))
        .unwrap();
        assert_eq!(gate.handle_heartbeat(&mut dos_hb).0, 401);
        assert!(!gate.is_node_quarantined(node_id));

        // 3. Valid heartbeat from the real boot key + node_api_key succeeds (200).
        let good_sig = sign_ed25519_with_frost_1of1(boot_share, hb_payload.as_bytes());
        let mut good_hb = serde_json::to_vec(&json!({
            "node_id": node_id,
            "timestamp": now,
            "epoch_beacon": beacon,
            "boot_pubkey_hex": boot_pk_hex,
            "signature_hex": HEXLOWER.encode(&good_sig),
            "node_api_key": node_key,
        }))
        .unwrap();
        assert_eq!(gate.handle_heartbeat(&mut good_hb).0, 200);
        assert!(!gate.is_node_quarantined(node_id));

        // 4. Authenticated node_api_key presenting a swapped boot key DOES quarantine (403).
        let mut auth_swap_hb = serde_json::to_vec(&json!({
            "node_id": node_id,
            "timestamp": now,
            "epoch_beacon": beacon,
            "boot_pubkey_hex": HEXLOWER.encode(&attacker_kp.group_public_key),
            "signature_hex": HEXLOWER.encode(&attacker_sig),
            "node_api_key": node_key,
        }))
        .unwrap();
        let (st, resp) = gate.handle_heartbeat(&mut auth_swap_hb);
        assert_eq!(st, 403);
        assert_eq!(resp["quarantined"], true);
        assert_eq!(resp["reason"], "unexpected_boot_pubkey_change");
        assert!(gate.is_node_quarantined(node_id));
    }

    #[test]
    fn monarch_boot_gate_unseal_blocks_cross_node_quarantine_dos_and_enforces_on_empty_state() {
        let op = frost_keygen_dealer(1, 1).unwrap();
        // 1. Enforce mode MUST fail closed even when inner.nodes is empty (e.g. restart without state file).
        let empty_gate = MonarchBootGateState::new(Some(op.group_public_key), None);
        assert!(empty_gate.enforces_registered_nodes());
        let deny = empty_gate.verify_threshold_tls_requester(
            "frost_tls_cert",
            Some("nl-edge-01"),
            None,
            None,
            "deadbeef",
            false,
        );
        assert!(matches!(deny, Err((403, _))));

        // 2. Attacker without per-node API key or matching verified SEV-SNP chip CANNOT quarantine victim.
        let gate = MonarchBootGateState::new(Some(op.group_public_key), None)
            .with_require_sev_report(false);
        let chip_victim = HEXLOWER.encode(&[0x11u8; 64]);
        let chip_attacker = HEXLOWER.encode(&[0x22u8; 64]);
        let meas = HEXLOWER.encode(&[0xAAu8; 48]);
        let mut reg = serde_json::to_vec(&json!({
            "node_id": "victim-edge-01",
            "unseal_half_hex": HEXLOWER.encode(&[0x42u8; 32]),
            "pinned_chip_id_hex": chip_victim,
            "expected_measurement_hex": meas,
        }))
        .unwrap();
        assert_eq!(gate.handle_register(&mut reg, true).0, 200);

        // Unbound caller sending ticketless unseal or wrong chip MUST get 401 and NOT quarantine victim.
        let enclave_x = FrostDkgTransportKeypair::generate().unwrap();
        let mut dos_req = serde_json::to_vec(&json!({
            "node_id": "victim-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_attacker,
            "boot_pubkey_hex": HEXLOWER.encode(&[0x99u8; 32]),
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x.public_key_bytes()),
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut dos_req);
        assert_eq!(st, 401);
        assert_eq!(resp["quarantined"], false);
        assert!(!gate.is_node_quarantined("victim-edge-01"));

        // 3. Even an attacker with their OWN valid SEV-SNP chip + trusted ARK chain CANNOT quarantine victim.
        let rng = SystemRandom::new();
        let ark_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_ASN1_SIGNING,
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                .unwrap()
                .as_ref(),
            &rng,
        )
        .unwrap();
        let ask_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_ASN1_SIGNING,
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                .unwrap()
                .as_ref(),
            &rng,
        )
        .unwrap();
        let attacker_vcek_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
                .unwrap()
                .as_ref(),
            &rng,
        )
        .unwrap();
        let ark_der = build_test_p384_cert(
            1,
            "AMD-ARK-Test",
            "AMD-ARK-Test",
            ark_kp.public_key().as_ref(),
            &ark_kp,
            true,
            None,
            &rng,
        );
        let ask_der = build_test_p384_cert(
            2,
            "AMD-ARK-Test",
            "AMD-ASK-Test",
            ask_kp.public_key().as_ref(),
            &ark_kp,
            true,
            None,
            &rng,
        );
        let attacker_chip_bytes = [0x22u8; 64];
        let attacker_vcek_der = build_test_p384_cert(
            3,
            "AMD-ASK-Test",
            "AMD-VCEK-Attacker",
            attacker_vcek_kp.public_key().as_ref(),
            &ask_kp,
            false,
            Some(&attacker_chip_bytes),
            &rng,
        );
        let ark_fp: [u8; 32] = Sha256::digest(&ark_der).into();
        let strict_gate = MonarchBootGateState::new(Some(op.group_public_key), None)
            .with_extra_trusted_ark_sha256(ark_fp);
        let mut reg_strict = serde_json::to_vec(&json!({
            "node_id": "victim-edge-02",
            "unseal_half_hex": HEXLOWER.encode(&[0x42u8; 32]),
            "pinned_chip_id_hex": chip_victim,
            "expected_measurement_hex": meas,
        }))
        .unwrap();
        assert_eq!(strict_gate.handle_register(&mut reg_strict, true).0, 200);

        let boot_pk = HEXLOWER.encode(&[0x88u8; 32]);
        let x_hex = HEXLOWER.encode(&enclave_x.public_key_bytes());
        let attacker_report = build_signed_sev_report(
            &attacker_vcek_kp,
            "victim-edge-02",
            &boot_pk,
            &x_hex,
            &[0xAAu8; 48],
            &attacker_chip_bytes,
            &rng,
        );
        let mut cross_blade_dos = serde_json::to_vec(&json!({
            "node_id": "victim-edge-02",
            "measurement_hex": meas,
            "chip_id_hex": chip_attacker,
            "boot_pubkey_hex": boot_pk,
            "x25519_pubkey_hex": x_hex,
            "sev_snp_report_b64": BASE64.encode(&attacker_report),
            "vcek_cert_der_b64": BASE64.encode(&attacker_vcek_der),
            "ask_cert_der_b64": BASE64.encode(&ask_der),
            "ark_cert_der_b64": BASE64.encode(&ark_der),
        }))
        .unwrap();
        let (st, resp) = strict_gate.handle_unseal(&mut cross_blade_dos);
        assert_eq!(st, 401);
        assert_eq!(resp["quarantined"], false);
        assert!(!strict_gate.is_node_quarantined("victim-edge-02"));
    }

    #[test]
    fn monarch_boot_gate_enforces_cve_2024_56161_tcb_floors_and_vcek_spl_oids() {
        let rng = SystemRandom::new();
        let ark_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_ASN1_SIGNING,
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                .unwrap()
                .as_ref(),
            &rng,
        )
        .unwrap();
        let ask_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_ASN1_SIGNING,
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                .unwrap()
                .as_ref(),
            &rng,
        )
        .unwrap();
        let vcek_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
                .unwrap()
                .as_ref(),
            &rng,
        )
        .unwrap();

        let node_id = "bg-mx-tcb";
        let boot_pk = HEXLOWER.encode(&[0x55u8; 32]);
        let x_hex = HEXLOWER.encode(&[0x66u8; 32]);
        let meas = [0xAAu8; 48];
        let chip = [0x11u8; 64];
        let vcek_pub_b64 = BASE64.encode(vcek_kp.public_key().as_ref());

        let safe_tcb = [4, 0, 0, 0, 0, 0, 29, 222];
        let downgraded_ucode_tcb = [4, 0, 0, 0, 0, 0, 29, 200]; // ucode < 213 (CVE-2024-56161)
        let zero_tcb = [0u8; 8];

        // 1. All-zero reported_tcb MUST fail closed.
        let r_zero = build_signed_sev_report_with_tcb(
            &vcek_kp, node_id, &boot_pk, &x_hex, &meas, &chip, zero_tcb, safe_tcb, safe_tcb,
            safe_tcb, &rng,
        );
        assert_eq!(
            MonarchBootGateState::verify_boot_sev_snp_report(
                &BASE64.encode(&r_zero),
                node_id,
                &boot_pk,
                &x_hex,
                &meas,
                &chip,
                Some(&vcek_pub_b64),
                None,
                None,
                None,
                None,
            ),
            Err("sev_snp_reported_tcb_below_minimum_floor")
        );

        // 2. Downgraded reported_tcb microcode (ucode=200 < 213) MUST fail closed.
        let r_bad_reported = build_signed_sev_report_with_tcb(
            &vcek_kp,
            node_id,
            &boot_pk,
            &x_hex,
            &meas,
            &chip,
            downgraded_ucode_tcb,
            safe_tcb,
            safe_tcb,
            safe_tcb,
            &rng,
        );
        assert_eq!(
            MonarchBootGateState::verify_boot_sev_snp_report(
                &BASE64.encode(&r_bad_reported),
                node_id,
                &boot_pk,
                &x_hex,
                &meas,
                &chip,
                Some(&vcek_pub_b64),
                None,
                None,
                None,
                None,
            ),
            Err("sev_snp_reported_tcb_below_minimum_floor")
        );

        // 3. Downgraded committed_tcb MUST fail closed even if reported_tcb looks safe.
        let r_bad_committed = build_signed_sev_report_with_tcb(
            &vcek_kp,
            node_id,
            &boot_pk,
            &x_hex,
            &meas,
            &chip,
            safe_tcb,
            safe_tcb,
            downgraded_ucode_tcb,
            safe_tcb,
            &rng,
        );
        assert_eq!(
            MonarchBootGateState::verify_boot_sev_snp_report(
                &BASE64.encode(&r_bad_committed),
                node_id,
                &boot_pk,
                &x_hex,
                &meas,
                &chip,
                Some(&vcek_pub_b64),
                None,
                None,
                None,
                None,
            ),
            Err("sev_snp_committed_tcb_below_minimum_floor")
        );

        // 4. Downgraded current_tcb MUST fail closed.
        let r_bad_current = build_signed_sev_report_with_tcb(
            &vcek_kp,
            node_id,
            &boot_pk,
            &x_hex,
            &meas,
            &chip,
            safe_tcb,
            downgraded_ucode_tcb,
            safe_tcb,
            safe_tcb,
            &rng,
        );
        assert_eq!(
            MonarchBootGateState::verify_boot_sev_snp_report(
                &BASE64.encode(&r_bad_current),
                node_id,
                &boot_pk,
                &x_hex,
                &meas,
                &chip,
                Some(&vcek_pub_b64),
                None,
                None,
                None,
                None,
            ),
            Err("sev_snp_current_tcb_below_minimum_floor")
        );

        // 5. VCEK certificate with missing SPL OIDs or mismatched ucodeSPL MUST fail closed!
        let ark_der = build_test_p384_cert(
            1,
            "AMD-ARK-Test",
            "AMD-ARK-Test",
            ark_kp.public_key().as_ref(),
            &ark_kp,
            true,
            None,
            &rng,
        );
        let ask_der = build_test_p384_cert(
            2,
            "AMD-ARK-Test",
            "AMD-ASK-Test",
            ask_kp.public_key().as_ref(),
            &ark_kp,
            true,
            None,
            &rng,
        );
        let ark_fp: [u8; 32] = Sha256::digest(&ark_der).into();
        let mut roots = default_trusted_amd_ark_sha256();
        roots.insert(ark_fp);

        let r_good = build_signed_sev_report_with_tcb(
            &vcek_kp, node_id, &boot_pk, &x_hex, &meas, &chip, safe_tcb, safe_tcb, safe_tcb,
            safe_tcb, &rng,
        );

        let vcek_no_spl = build_test_p384_cert_with_spls(
            3,
            "AMD-ASK-Test",
            "AMD-VCEK-NoSpl",
            vcek_kp.public_key().as_ref(),
            &ask_kp,
            false,
            Some(&chip),
            Some("Milan-B0"),
            None,
            &rng,
        );
        assert_eq!(
            MonarchBootGateState::verify_boot_sev_snp_report_with_roots(
                &BASE64.encode(&r_good),
                node_id,
                &boot_pk,
                &x_hex,
                &meas,
                &chip,
                None,
                Some(&BASE64.encode(&vcek_no_spl)),
                Some(&BASE64.encode(&ask_der)),
                Some(&BASE64.encode(&ark_der)),
                None,
                &roots,
                unix_now_secs(),
            ),
            Err("sev_snp_vcek_missing_spl_extension")
        );

        let vcek_wrong_spl = build_test_p384_cert_with_spls(
            4,
            "AMD-ASK-Test",
            "AMD-VCEK-WrongSpl",
            vcek_kp.public_key().as_ref(),
            &ask_kp,
            false,
            Some(&chip),
            Some("Milan-B0"),
            Some((4, 0, 29, 221, None)), // ucode=221 != report's 222
            &rng,
        );
        assert_eq!(
            MonarchBootGateState::verify_boot_sev_snp_report_with_roots(
                &BASE64.encode(&r_good),
                node_id,
                &boot_pk,
                &x_hex,
                &meas,
                &chip,
                None,
                Some(&BASE64.encode(&vcek_wrong_spl)),
                Some(&BASE64.encode(&ask_der)),
                Some(&BASE64.encode(&ark_der)),
                None,
                &roots,
                unix_now_secs(),
            ),
            Err("sev_snp_vcek_spl_mismatch")
        );
    }
}
