use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::sev_snp::HardwareSealingKey;

pub const VAULT_MAGIC: &[u8; 8] = b"ELKUKI01";
pub const VAULT_VERSION: u8 = 1;
pub const BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT: u8 = 1;
/// Binding mode 2: `VCEK(GUEST_POLICY | TCB_VERSION)` (non-debug, TCB-floored,
/// chip-bound, omitting `MEASUREMENT`) mixed via keyed BLAKE3 with a per-host
/// wrap secret loaded from the attested `secrets` / `node.env` file. Permitted
/// strictly for upgrade-surviving state (`caddy-cache` and `node-apps-state`) so
/// ACME certificates and sealed NVMe app state survive UKI upgrades without
/// letting an unbootstrapped image decrypt the vault.
pub const BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP: u8 = 2;
/// Binding mode 3: `VCEK(GUEST_POLICY | MEASUREMENT | TCB_VERSION)` (Half 1 from AMD PSP)
/// mixed via keyed BLAKE3 with a 32-byte `monarch_half` (Half 2 held strictly in Monarch
/// locked RAM and released only upon an operator-signed Boot Ticket + pinned CHIP_ID).
pub const BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF: u8 = 3;
pub const MIN_WRAP_SECRET_BYTES: usize = 16;
const MAX_WRAP_ENV_FILE_BYTES: u64 = 512 * 1024;
const UPGRADE_WRAP_KDF_CONTEXT: &[u8] = b"elektrine-uki-seal-v2:upgrade-wrap-key\0";
const MONARCH_SPLIT_KDF_CONTEXT: &[u8] = b"elektrine-uki-seal-v3:monarch-split-key\0";
/// Header flag byte (`header[11]`) indicating that the `ELKRAW01` monotonic
/// slot sequence number is cryptographically bound into both the AEAD AAD
/// (`header || "ELKSEQ01" || seq_le64`) and the authenticated `VaultPayload`.
pub const VAULT_FLAG_SEQ_BOUND: u8 = 0x01;
const SEQ_AAD_DOMAIN: &[u8; 8] = b"ELKSEQ01";
pub const VAULT_HEADER_LEN: usize = 76;
pub const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_VAULT_BYTES: usize = 16 * 1024 * 1024;

const KDF_CONTEXT: &[u8] = b"elektrine-uki-seal-v1:aead-key\0";
const DOMAIN_TAG_SECRETS: u8 = 1;
const DOMAIN_TAG_CADDY_CACHE: u8 = 2;
const DOMAIN_TAG_KT_WITNESS_STATE: u8 = 3;
const DOMAIN_TAG_NODE_APPS_STATE: u8 = 4;
const DOMAIN_TAG_MTA_STATE: u8 = 5;
const DOMAIN_TAG_MONARCH_STATE: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultDomain {
    Secrets,
    CaddyCache,
    KtWitnessState,
    NodeAppsState,
    MtaState,
    MonarchState,
}

impl VaultDomain {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "secrets" | "boot-secrets" => Ok(Self::Secrets),
            "caddy-cache" | "caddy" => Ok(Self::CaddyCache),
            "kt-witness-state" | "kt-witness" => Ok(Self::KtWitnessState),
            "node-apps-state" | "node-apps" => Ok(Self::NodeAppsState),
            "mta-state" | "mta" => Ok(Self::MtaState),
            "monarch-state" | "monarch" => Ok(Self::MonarchState),
            other => Err(format!(
                "unsupported vault domain '{other}' (expected secrets, caddy-cache, kt-witness-state, node-apps-state, mta-state, or monarch-state)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secrets => "secrets",
            Self::CaddyCache => "caddy-cache",
            Self::KtWitnessState => "kt-witness-state",
            Self::NodeAppsState => "node-apps-state",
            Self::MtaState => "mta-state",
            Self::MonarchState => "monarch-state",
        }
    }

    pub fn tag_byte(self) -> u8 {
        match self {
            Self::Secrets => DOMAIN_TAG_SECRETS,
            Self::CaddyCache => DOMAIN_TAG_CADDY_CACHE,
            Self::KtWitnessState => DOMAIN_TAG_KT_WITNESS_STATE,
            Self::NodeAppsState => DOMAIN_TAG_NODE_APPS_STATE,
            Self::MtaState => DOMAIN_TAG_MTA_STATE,
            Self::MonarchState => DOMAIN_TAG_MONARCH_STATE,
        }
    }

    pub fn kdf_info(self) -> &'static [u8] {
        match self {
            Self::Secrets => b"elektrine-uki-seal-v2:domain:secrets\0",
            Self::CaddyCache => b"elektrine-uki-seal-v2:domain:caddy-cache\0",
            Self::KtWitnessState => b"elektrine-uki-seal-v2:domain:kt-witness-state\0",
            Self::NodeAppsState => b"elektrine-uki-seal-v2:domain:node-apps-state\0",
            Self::MtaState => b"elektrine-uki-seal-v2:domain:mta-state\0",
            Self::MonarchState => b"elektrine-uki-seal-v2:domain:monarch-state\0",
        }
    }

    pub fn allows_upgrade_wrap_binding(self) -> bool {
        matches!(
            self,
            Self::CaddyCache
                | Self::NodeAppsState
                | Self::MtaState
                | Self::KtWitnessState
                | Self::MonarchState
        )
    }

    pub fn wrap_key_env_var(self) -> Option<&'static str> {
        match self {
            Self::CaddyCache => Some("EDGE_CADDY_CACHE_WRAP_KEY"),
            Self::NodeAppsState => Some("NODE_APPS_STATE_WRAP_KEY"),
            Self::MtaState => Some("ELEKTRINE_STATE_SEAL_KEY_HEX"),
            Self::KtWitnessState => Some("KT_WITNESS_STATE_WRAP_KEY"),
            Self::MonarchState => Some("MONARCH_STATE_WRAP_KEY"),
            Self::Secrets => None,
        }
    }

    pub fn allows_path(self, rel: &str) -> bool {
        if !is_allowed_secret_path(rel) {
            return false;
        }
        match self {
            Self::Secrets => true,
            Self::CaddyCache => rel.starts_with("run/caddy/"),
            Self::KtWitnessState => rel.starts_with("var/lib/kt-witness/"),
            Self::NodeAppsState => rel.starts_with("var/lib/elektrine-node-apps/"),
            Self::MtaState => {
                rel.starts_with("run/elektrine/mta-state/")
                    || rel.starts_with("var/lib/elektrine/dkim/")
            }
            Self::MonarchState => rel.starts_with("var/lib/elektrine-monarch/"),
        }
    }
}

/// Honest runtime status of process memory hardening probes.
/// Never fabricates `true` when a kernel check fails or is unsupported on the host OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessMemoryHardeningStatus {
    pub rlimit_core_zero: bool,
    pub dumpable_disabled: bool,
    pub mlockall_active: bool,
}

/// Probes current process memory-hardening state using real OS syscalls and `/proc/self/status`.
/// Reports `false` for any invariant that cannot be proven.
pub fn probe_process_memory_hardening() -> ProcessMemoryHardeningStatus {
    #[cfg(unix)]
    let rlimit_core_zero = {
        let mut rlim = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `getrlimit(RLIMIT_CORE, &mut rlim)` writes into a valid `libc::rlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rlim) };
        rc == 0 && rlim.rlim_cur == 0 && rlim.rlim_max == 0
    };
    #[cfg(not(unix))]
    let rlimit_core_zero = false;

    #[cfg(target_os = "linux")]
    let dumpable_disabled = {
        // SAFETY: `prctl(PR_GET_DUMPABLE)` takes scalar zero arguments.
        unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) == 0 }
    };
    #[cfg(not(target_os = "linux"))]
    let dumpable_disabled = false;

    #[cfg(target_os = "linux")]
    let mlockall_active = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|line| {
                line.strip_prefix("VmLck:")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|num| num.parse::<u64>().ok())
            })
        })
        .is_some_and(|kb| kb > 0);
    #[cfg(not(target_os = "linux"))]
    let mlockall_active = false;

    ProcessMemoryHardeningStatus {
        rlimit_core_zero,
        dumpable_disabled,
        mlockall_active,
    }
}

/// Hardens the `uki-seal` process against core dumps, ptrace memory inspection,
/// and swapping, returning an honest `ProcessMemoryHardeningStatus` verified
/// directly from kernel state (never fabricating `true` on failure).
pub fn harden_process_memory_checked() -> ProcessMemoryHardeningStatus {
    #[cfg(unix)]
    {
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `setrlimit(RLIMIT_CORE, 0)` takes a valid POD `libc::rlimit`.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) } != 0 {
            eprintln!(
                "uki-seal warning: setrlimit(RLIMIT_CORE=0) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` takes plain scalar arguments.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            eprintln!(
                "uki-seal warning: prctl(PR_SET_DUMPABLE, 0) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: Locking current and future pages into RAM prevents key paging to swap.
        if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
            eprintln!(
                "uki-seal warning: mlockall(MCL_CURRENT | MCL_FUTURE) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    probe_process_memory_hardening()
}

/// Hardens the `uki-seal` process against core dumps and ptrace memory inspection.
pub fn harden_process_memory() {
    let _ = harden_process_memory_checked();
}
/// Minimum plausible Unix wall-clock epoch (2026-12-01T00:00:00Z, matching the
/// pinned UKI Debian snapshot). Defeats hypervisor virtual-RTC rollback before
/// NTS (`chrony`) has synchronized during early boot.
pub const MIN_BOOTSTRAP_UNIX_SECS: u64 = 1_796_083_200;

pub const EXACT_ALLOWLIST: &[&str] = &[
    "etc/elektrine-edge/env",
    "etc/elektrine-edge/ingress.env",
    "etc/elektrine-maid-agent.env",
    "etc/elektrine-maid-credentials.env",
    "etc/elektrine-kt-witness.env",
    "etc/elektrine-node/node.env",
    "etc/elektrine-node/node.env.sig",
    "etc/systemd/network/10-elektrine-disk-wan.network",
    "etc/wireguard/wg-mesh.conf",
    "opt/elektrine-mta/mta.env",
    "opt/elektrine-monarch/monarch.env",
    "run/elektrine/node.env",
    "run/elektrine/node.env.sig",
];

pub const SUBTREE_ALLOWLIST: &[&str] = &[
    "opt/elektrine/certs/",
    "opt/elektrine-mta/dkim/",
    "var/lib/elektrine/dkim/",
    "var/lib/kt-witness/",
    "var/lib/elektrine-monarch/",
    "var/lib/elektrine-node-apps/",
    "run/caddy/",
    "run/elektrine/mta-state/",
];

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultFile {
    pub path: String,
    pub mode: u32,
    pub data_b64: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultPayload {
    pub version: u8,
    pub files: Vec<VaultFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_seq: Option<u64>,
}

fn is_valid_segment_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '@' | '-')
}

/// Validates that a relative path belongs strictly to the boot-secret allowlist
/// with no traversal, control bytes, hidden dotfiles, or deep nesting.
pub fn is_allowed_secret_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains("..")
    {
        return false;
    }
    if rel.chars().any(|c| c.is_control()) {
        return false;
    }
    if EXACT_ALLOWLIST.contains(&rel) {
        return true;
    }

    for prefix in SUBTREE_ALLOWLIST {
        if let Some(rest) = rel.strip_prefix(prefix) {
            if rest.is_empty() {
                return false;
            }
            let segments: Vec<&str> = rest.split('/').collect();
            if !(1..=6).contains(&segments.len()) {
                return false;
            }
            if segments.iter().all(|seg| {
                !seg.is_empty()
                    && *seg != "."
                    && *seg != ".."
                    && !seg.starts_with('.')
                    && seg.chars().all(is_valid_segment_char)
            }) {
                return true;
            }
            return false;
        }
    }

    false
}

pub fn derive_aead_key_for_domain(
    hw_key: &[u8; 32],
    kdf_salt: &[u8; 32],
    header_prefix: &[u8; 20],
    domain: VaultDomain,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(hw_key);
    hasher.update(KDF_CONTEXT);
    hasher.update(domain.kdf_info());
    hasher.update(kdf_salt);
    hasher.update(header_prefix);
    let out = hasher.finalize();
    Zeroizing::new(*out.as_bytes())
}

/// Mixes a chip+policy+TCB hardware key (`SEALING_FIELD_SELECT_UPGRADE_WRAP`)
/// with a high-entropy wrap secret from the `MEASUREMENT`-sealed `secrets`
/// vault so `caddy-cache` survives UKI upgrades while staying bound to both
/// the physical AMD SEV-SNP chip and the operator-attested host secrets.
pub fn derive_wrapped_hardware_sealing_key(
    chip_hw: &HardwareSealingKey,
    wrap_secret: &[u8],
) -> Result<HardwareSealingKey, String> {
    if wrap_secret.len() < MIN_WRAP_SECRET_BYTES {
        return Err(format!(
            "caddy-cache wrap secret too short ({} bytes, minimum {MIN_WRAP_SECRET_BYTES})",
            wrap_secret.len()
        ));
    }
    let mut hasher = blake3::Hasher::new_keyed(&chip_hw.key);
    hasher.update(UPGRADE_WRAP_KDF_CONTEXT);
    hasher.update(wrap_secret);
    let out = hasher.finalize();
    Ok(HardwareSealingKey {
        key: Zeroizing::new(*out.as_bytes()),
        measurement: chip_hw.measurement,
    })
}

/// Cryptographically combines AMD SEV-SNP Half 1 (`hw.key`, bound to VCEK + policy +
/// measurement + TCB) with Monarch locked-RAM Half 2 (`monarch_half`, 32 bytes) via
/// keyed BLAKE3 so an offline attacker or cold-boot interposer cannot decrypt `ELKRAW01`
/// without Monarch authorizing the boot.
pub fn derive_monarch_split_hardware_sealing_key(
    hw: &HardwareSealingKey,
    monarch_half: &[u8; 32],
) -> Result<HardwareSealingKey, String> {
    if monarch_half.iter().all(|&b| b == 0) {
        return Err("refusing all-zero Monarch unseal half".to_string());
    }
    let mut hasher = blake3::Hasher::new_keyed(&hw.key);
    hasher.update(MONARCH_SPLIT_KDF_CONTEXT);
    hasher.update(monarch_half);
    let out = hasher.finalize();
    Ok(HardwareSealingKey {
        key: Zeroizing::new(*out.as_bytes()),
        measurement: hw.measurement,
    })
}

/// Loads a 32-byte Monarch unseal half from a regular non-symlink file (accepts
/// either 32 raw bytes or 64 ASCII hex characters).
pub fn load_monarch_unseal_half_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat Monarch half file {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular or symlink Monarch half file {}",
            path.display()
        ));
    }
    if meta.len() > 256 {
        return Err(format!(
            "Monarch half file {} is unexpectedly large ({} bytes)",
            path.display(),
            meta.len()
        ));
    }
    let raw = Zeroizing::new(
        fs::read(path)
            .map_err(|e| format!("failed to read Monarch half file {}: {e}", path.display()))?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    if raw.len() == 32 {
        out.copy_from_slice(&raw);
    } else {
        let trimmed = std::str::from_utf8(&raw)
            .map_err(|_| "Monarch half file must be 32 raw bytes or 64 hex chars".to_string())?
            .trim();
        let decoded = Zeroizing::new(
            data_encoding::HEXLOWER_PERMISSIVE
                .decode(trimmed.as_bytes())
                .map_err(|_| "invalid hex in Monarch half file".to_string())?,
        );
        if decoded.len() != 32 {
            return Err(format!(
                "Monarch half must be 32 bytes (got {} bytes)",
                decoded.len()
            ));
        }
        out.copy_from_slice(&decoded);
    }
    if out.iter().all(|&b| b == 0) {
        return Err("refusing all-zero Monarch unseal half".to_string());
    }
    Ok(out)
}

/// Loads the domain-specific per-host upgrade-wrap secret directly from a
/// sealed runtime env file (`EDGE_CADDY_CACHE_WRAP_KEY` for `caddy-cache`,
/// `NODE_APPS_STATE_WRAP_KEY` for `node-apps-state`,
/// `ELEKTRINE_STATE_SEAL_KEY_HEX` for `mta-state`,
/// `KT_WITNESS_STATE_WRAP_KEY` for `kt-witness-state`) without passing secret
/// material through argv or shell variables. Never falls back to control-plane
/// bearer tokens (`EDGE_SITE_TOKEN` or `NODE_API_KEY`).
pub fn load_optional_wrap_secret_from_env_file(
    path: &Path,
    domain: VaultDomain,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let Some(env_key) = domain.wrap_key_env_var() else {
        return Err(format!(
            "upgrade-wrap binding is disallowed for domain '{}'",
            domain.as_str()
        ));
    };
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat wrap-key env {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "wrap-key env path is not a regular file: {}",
            path.display()
        ));
    }
    if meta.len() > MAX_WRAP_ENV_FILE_BYTES {
        return Err(format!(
            "wrap-key env {} ({} bytes) exceeds limit",
            path.display(),
            meta.len()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);

    let mut raw = Zeroizing::new(String::new());
    opts.open(path)
        .map_err(|e| format!("failed opening wrap-key env {}: {e}", path.display()))?
        .take(MAX_WRAP_ENV_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed reading wrap-key env {}: {e}", path.display()))?;
    if raw.len() as u64 > MAX_WRAP_ENV_FILE_BYTES {
        return Err(format!("wrap-key env {} exceeds limit", path.display()));
    }

    let mut dedicated: Option<Zeroizing<Vec<u8>>> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim() != env_key {
            continue;
        }
        let mut val = v.trim();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = &val[1..val.len() - 1];
        }
        if val.len() < MIN_WRAP_SECRET_BYTES {
            return Err(format!(
                "{env_key} in {} is shorter than {MIN_WRAP_SECRET_BYTES} bytes",
                path.display()
            ));
        }
        dedicated = Some(Zeroizing::new(val.as_bytes().to_vec()));
    }

    Ok(dedicated)
}

/// Requires the domain-specific per-host upgrade-wrap secret in `path`.
pub fn load_wrap_secret_from_env_file(
    path: &Path,
    domain: VaultDomain,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let env_key = domain.wrap_key_env_var().ok_or_else(|| {
        format!(
            "upgrade-wrap binding is disallowed for domain '{}'",
            domain.as_str()
        )
    })?;
    load_optional_wrap_secret_from_env_file(path, domain)?.ok_or_else(|| {
        format!(
            "no valid dedicated {env_key} (>= {MIN_WRAP_SECRET_BYTES} bytes) found in {}",
            path.display()
        )
    })
}

/// Loads the dedicated per-host `caddy-cache` wrap secret (`EDGE_CADDY_CACHE_WRAP_KEY`)
/// directly from a sealed runtime env file.
pub fn load_optional_caddy_wrap_secret_from_env_file(
    path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    load_optional_wrap_secret_from_env_file(path, VaultDomain::CaddyCache)
}

/// Requires a dedicated `EDGE_CADDY_CACHE_WRAP_KEY` in `path`.
pub fn load_caddy_wrap_secret_from_env_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    load_wrap_secret_from_env_file(path, VaultDomain::CaddyCache)
}

/// Validates the `ELKUKI01` magic/version header and returns the binding mode byte (`header[9]`).
pub fn peek_vault_binding_mode(vault_bytes: &[u8]) -> Result<u8, String> {
    if vault_bytes.len() <= VAULT_HEADER_LEN {
        return Err("sealed vault truncated or missing header".to_string());
    }
    if &vault_bytes[0..8] != VAULT_MAGIC {
        return Err("invalid sealed vault magic".to_string());
    }
    if vault_bytes[8] != VAULT_VERSION {
        return Err(format!("unsupported vault version {}", vault_bytes[8]));
    }
    Ok(vault_bytes[9])
}

pub fn encrypt_payload_with_key(
    payload: &VaultPayload,
    hw: &HardwareSealingKey,
) -> Result<Vec<u8>, String> {
    encrypt_payload_with_key_and_domain(payload, hw, VaultDomain::Secrets)
}

pub fn encrypt_payload_with_key_and_domain(
    payload: &VaultPayload,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
) -> Result<Vec<u8>, String> {
    encrypt_payload_with_key_domain_and_seq(payload, hw, domain, None)
}

pub fn encrypt_payload_with_key_domain_and_seq(
    payload: &VaultPayload,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
    raw_seq: Option<u64>,
) -> Result<Vec<u8>, String> {
    encrypt_payload_with_key_domain_seq_and_binding(
        payload,
        hw,
        domain,
        raw_seq,
        BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
    )
}

pub fn encrypt_payload_with_key_domain_seq_and_binding(
    payload: &VaultPayload,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
    raw_seq: Option<u64>,
    binding_mode: u8,
) -> Result<Vec<u8>, String> {
    match binding_mode {
        BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT
        | BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF => {}
        BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP => {
            if !domain.allows_upgrade_wrap_binding() {
                return Err(format!(
                    "upgrade-wrap vault binding mode is disallowed for domain '{}'",
                    domain.as_str()
                ));
            }
        }
        other => {
            return Err(format!("unsupported vault binding mode {other}"));
        }
    }
    if let Some(seq) = raw_seq
        && (seq == 0 || seq == u64::MAX)
    {
        return Err(format!("invalid vault raw_seq {seq}"));
    }
    for entry in &payload.files {
        if !domain.allows_path(&entry.path) {
            return Err(format!(
                "path {} is not permitted in vault domain '{}'",
                entry.path,
                domain.as_str()
            ));
        }
    }
    let effective_payload = VaultPayload {
        version: payload.version,
        files: payload
            .files
            .iter()
            .map(|f| VaultFile {
                path: f.path.clone(),
                mode: f.mode,
                data_b64: f.data_b64.clone(),
            })
            .collect(),
        raw_seq,
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&effective_payload).map_err(|e| format!("JSON encode error: {e}"))?,
    );
    if plaintext.len() > MAX_VAULT_BYTES {
        return Err(format!(
            "vault plaintext ({} bytes) exceeds MAX_VAULT_BYTES ({MAX_VAULT_BYTES})",
            plaintext.len()
        ));
    }

    let mut kdf_salt = [0u8; 32];
    getrandom::fill(&mut kdf_salt).map_err(|e| format!("getrandom salt failed: {e}"))?;
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|e| format!("getrandom nonce failed: {e}"))?;

    let mut header = [0u8; VAULT_HEADER_LEN];
    header[0..8].copy_from_slice(VAULT_MAGIC);
    header[8] = VAULT_VERSION;
    header[9] = binding_mode;
    header[10] = domain.tag_byte();
    header[11] = if raw_seq.is_some() {
        VAULT_FLAG_SEQ_BOUND
    } else {
        0
    };
    header[12..20].copy_from_slice(&hw.measurement[0..8]);
    header[20..52].copy_from_slice(&kdf_salt);
    header[52..76].copy_from_slice(&nonce);

    let header_prefix: [u8; 20] = header[0..20]
        .try_into()
        .map_err(|_| "header prefix slice error".to_string())?;
    let aead_key = derive_aead_key_for_domain(&hw.key, &kdf_salt, &header_prefix, domain);
    let cipher = XChaCha20Poly1305::new((&*aead_key).into());
    let mut aad = Vec::with_capacity(VAULT_HEADER_LEN + 16);
    aad.extend_from_slice(&header);
    if let Some(seq) = raw_seq {
        aad.extend_from_slice(SEQ_AAD_DOMAIN);
        aad.extend_from_slice(&seq.to_le_bytes());
    }
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| "vault AEAD encryption failed".to_string())?;

    let total_len = VAULT_HEADER_LEN + ciphertext.len();
    if total_len > MAX_VAULT_BYTES {
        return Err(format!(
            "sealed vault ({total_len} bytes) exceeds MAX_VAULT_BYTES ({MAX_VAULT_BYTES})"
        ));
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_payload_with_key(
    vault_bytes: &[u8],
    hw: &HardwareSealingKey,
) -> Result<VaultPayload, String> {
    decrypt_payload_with_key_and_domain(vault_bytes, hw, VaultDomain::Secrets)
}

pub fn decrypt_payload_with_key_and_domain(
    vault_bytes: &[u8],
    hw: &HardwareSealingKey,
    expected_domain: VaultDomain,
) -> Result<VaultPayload, String> {
    decrypt_payload_with_key_domain_and_seq(vault_bytes, hw, expected_domain, None, false)
}

pub fn decrypt_payload_with_key_domain_and_seq(
    vault_bytes: &[u8],
    hw: &HardwareSealingKey,
    expected_domain: VaultDomain,
    expected_raw_seq: Option<u64>,
    require_seq_bound: bool,
) -> Result<VaultPayload, String> {
    decrypt_payload_with_key_domain_seq_and_binding(
        vault_bytes,
        hw,
        expected_domain,
        expected_raw_seq,
        require_seq_bound,
        BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
    )
}

pub fn decrypt_payload_with_key_domain_seq_and_binding(
    vault_bytes: &[u8],
    hw: &HardwareSealingKey,
    expected_domain: VaultDomain,
    expected_raw_seq: Option<u64>,
    require_seq_bound: bool,
    expected_binding_mode: u8,
) -> Result<VaultPayload, String> {
    match expected_binding_mode {
        BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT
        | BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF => {}
        BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP => {
            if !expected_domain.allows_upgrade_wrap_binding() {
                return Err(format!(
                    "upgrade-wrap vault binding mode is disallowed for domain '{}'",
                    expected_domain.as_str()
                ));
            }
        }
        other => {
            return Err(format!("unsupported vault binding mode {other}"));
        }
    }
    if vault_bytes.len() > MAX_VAULT_BYTES {
        return Err(format!(
            "vault size ({} bytes) exceeds MAX_VAULT_BYTES ({MAX_VAULT_BYTES})",
            vault_bytes.len()
        ));
    }
    if vault_bytes.len() <= VAULT_HEADER_LEN {
        return Err("sealed vault truncated or missing header".to_string());
    }

    let header: [u8; VAULT_HEADER_LEN] = vault_bytes[..VAULT_HEADER_LEN]
        .try_into()
        .map_err(|_| "invalid vault header slice".to_string())?;
    if &header[0..8] != VAULT_MAGIC {
        return Err("invalid sealed vault magic".to_string());
    }
    if header[8] != VAULT_VERSION {
        return Err(format!("unsupported vault version {}", header[8]));
    }
    if header[9] != expected_binding_mode {
        return Err(format!(
            "vault binding mode mismatch: expected {}, found {}",
            expected_binding_mode, header[9]
        ));
    }

    let header_domain_tag = header[10];
    let header_flags = header[11];
    if header_flags != 0 && header_flags != VAULT_FLAG_SEQ_BOUND {
        return Err(format!(
            "unsupported vault header flags 0x{header_flags:02x}"
        ));
    }
    let is_seq_bound = header_flags == VAULT_FLAG_SEQ_BOUND;
    if require_seq_bound && !is_seq_bound {
        return Err(
            "raw vault rollback protection requires sequence-authenticated ELKUKI01 vault (flag 0x01); refusing unauthenticated outer seq"
                .to_string(),
        );
    }
    if is_seq_bound && expected_raw_seq.is_none() {
        return Err(
            "sequence-authenticated ELKUKI01 vault requires expected raw slot sequence number"
                .to_string(),
        );
    }
    let header_prefix: [u8; 20] = header[0..20]
        .try_into()
        .map_err(|_| "header prefix slice error".to_string())?;
    let kdf_salt: [u8; 32] = header[20..52]
        .try_into()
        .map_err(|_| "salt slice error".to_string())?;
    let nonce: [u8; 24] = header[52..76]
        .try_into()
        .map_err(|_| "nonce slice error".to_string())?;

    if header_domain_tag != expected_domain.tag_byte() {
        return Err(format!(
            "vault domain mismatch: expected '{}' (tag {}), found tag {}",
            expected_domain.as_str(),
            expected_domain.tag_byte(),
            header_domain_tag
        ));
    }
    let aead_key = derive_aead_key_for_domain(&hw.key, &kdf_salt, &header_prefix, expected_domain);

    let cipher = XChaCha20Poly1305::new((&*aead_key).into());
    let vault_meas_prefix = &header[12..20];
    let cur_meas_prefix = &hw.measurement[0..8];

    let mut aad = Vec::with_capacity(VAULT_HEADER_LEN + 16);
    aad.extend_from_slice(&header);
    if is_seq_bound && let Some(seq) = expected_raw_seq {
        aad.extend_from_slice(SEQ_AAD_DOMAIN);
        aad.extend_from_slice(&seq.to_le_bytes());
    }

    let plaintext = match cipher.decrypt(
        (&nonce).into(),
        Payload {
            msg: &vault_bytes[VAULT_HEADER_LEN..],
            aad: &aad,
        },
    ) {
        Ok(pt) => Zeroizing::new(pt),
        Err(_) => {
            if expected_binding_mode == BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP {
                return Err(
                    "AEAD decryption failed: ciphertext tampered, forged raw slot sequence number, wrong SEV-SNP chip/policy/TCB, or wrong caddy-cache wrap key"
                        .to_string(),
                );
            }
            if vault_meas_prefix != cur_meas_prefix {
                return Err(format!(
                    "AEAD decryption failed: vault was sealed for measurement prefix {}, current guest is {}; re-seal required for UKI upgrade",
                    HEXLOWER.encode(vault_meas_prefix),
                    HEXLOWER.encode(cur_meas_prefix),
                ));
            }
            if is_seq_bound {
                return Err(
                    "AEAD decryption failed: ciphertext tampered, forged raw slot sequence number, or wrong SEV-SNP chip/policy/measurement"
                        .to_string(),
                );
            }
            return Err(
                "AEAD decryption failed: ciphertext tampered or wrong SEV-SNP chip/policy/measurement"
                    .to_string(),
            );
        }
    };

    let payload: VaultPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("failed to parse unsealed vault payload: {e}"))?;
    if payload.version != VAULT_VERSION {
        return Err(format!("unsupported payload version {}", payload.version));
    }
    if is_seq_bound {
        if payload.raw_seq != expected_raw_seq {
            return Err(format!(
                "authenticated vault payload raw_seq ({:?}) does not match outer raw slot seq ({:?})",
                payload.raw_seq, expected_raw_seq
            ));
        }
    } else if payload.raw_seq.is_some() {
        return Err("unflagged vault payload unexpectedly contains raw_seq".to_string());
    }

    let mut seen_paths = BTreeSet::new();
    for entry in &payload.files {
        if !expected_domain.allows_path(&entry.path) {
            return Err(format!(
                "unsealed vault contains path disallowed for domain '{}': {}",
                expected_domain.as_str(),
                entry.path
            ));
        }
        if !seen_paths.insert(entry.path.as_str()) {
            return Err(format!(
                "unsealed vault contains duplicate path: {}",
                entry.path
            ));
        }
        let decoded = Zeroizing::new(
            BASE64
                .decode(entry.data_b64.as_bytes())
                .map_err(|e| format!("invalid base64 for {}: {e}", entry.path))?,
        );
        if decoded.len() > MAX_FILE_BYTES {
            return Err(format!(
                "unsealed file {} ({} bytes) exceeds MAX_FILE_BYTES",
                entry.path,
                decoded.len()
            ));
        }
    }

    Ok(payload)
}

fn ensure_no_symlink_components(base: &Path, rel: &Path) -> Result<(), String> {
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                if let Ok(meta) = fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(format!(
                        "refusing symlink path component: {}",
                        cur.display()
                    ));
                }
            }
            _ => {
                return Err(format!("invalid path component in {}", rel.display()));
            }
        }
    }
    Ok(())
}

fn read_regular_file_bounded(path: &Path) -> Result<(Vec<u8>, u32), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat failed for {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    let len = meta.len() as usize;
    if len > MAX_FILE_BYTES {
        return Err(format!(
            "file {} ({len} bytes) exceeds MAX_FILE_BYTES ({MAX_FILE_BYTES})",
            path.display()
        ));
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = open_opts
        .open(path)
        .map_err(|e| format!("open failed for {}: {e}", path.display()))?;
    let fd_meta = f
        .metadata()
        .map_err(|e| format!("fstat failed for {}: {e}", path.display()))?;
    if !fd_meta.file_type().is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(len));
    f.take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed for {}: {e}", path.display()))?;
    if buf.len() > MAX_FILE_BYTES {
        return Err(format!("file {} grew past MAX_FILE_BYTES", path.display()));
    }
    let mode = meta.permissions().mode() & 0o644;
    Ok((buf.to_vec(), mode))
}

fn collect_subtree_files(
    src_root: &Path,
    subtree_rel: &str,
    out: &mut Vec<VaultFile>,
    total_bytes: &mut usize,
) -> Result<(), String> {
    let base_rel = subtree_rel.trim_end_matches('/');
    let base_path = src_root.join(base_rel);
    let Ok(base_meta) = fs::symlink_metadata(&base_path) else {
        return Ok(());
    };
    if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
        return Ok(());
    }

    let mut stack: Vec<(PathBuf, String, usize)> = vec![(base_path, subtree_rel.to_string(), 0)];
    while let Some((dir_path, rel_prefix, depth)) = stack.pop() {
        if depth >= 6 {
            continue;
        }
        let entries = fs::read_dir(&dir_path)
            .map_err(|e| format!("read_dir failed for {}: {e}", dir_path.display()))?;
        let mut sorted: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                sorted.push((name.to_string(), entry.path()));
            }
        }
        sorted.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, child_path) in sorted {
            if name.starts_with('.') {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&child_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let child_rel = format!("{rel_prefix}{name}");
            if meta.file_type().is_dir() {
                if name.chars().all(is_valid_segment_char) {
                    stack.push((child_path, format!("{child_rel}/"), depth + 1));
                }
            } else if meta.file_type().is_file() {
                if !is_allowed_secret_path(&child_rel) {
                    continue;
                }
                let (mut data, mode) = read_regular_file_bounded(&child_path)?;
                *total_bytes = total_bytes.saturating_add(data.len());
                if *total_bytes > MAX_VAULT_BYTES {
                    data.zeroize();
                    return Err("total boot secret size exceeds MAX_VAULT_BYTES".to_string());
                }
                let data_b64 = BASE64.encode(&data);
                data.zeroize();
                out.push(VaultFile {
                    path: child_rel,
                    mode,
                    data_b64,
                });
            }
        }
    }
    Ok(())
}

pub fn collect_allowlisted_files(src_dir: &Path) -> Result<VaultPayload, String> {
    let mut files = Vec::new();
    let mut total_bytes = 0usize;

    for exact in EXACT_ALLOWLIST {
        let p = src_dir.join(exact);
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let (mut data, mode) = read_regular_file_bounded(&p)?;
        total_bytes = total_bytes.saturating_add(data.len());
        if total_bytes > MAX_VAULT_BYTES {
            data.zeroize();
            return Err("total boot secret size exceeds MAX_VAULT_BYTES".to_string());
        }
        let data_b64 = BASE64.encode(&data);
        data.zeroize();
        files.push(VaultFile {
            path: (*exact).to_string(),
            mode,
            data_b64,
        });
    }

    for subtree in SUBTREE_ALLOWLIST {
        collect_subtree_files(src_dir, subtree, &mut files, &mut total_bytes)?;
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    if files.is_empty() {
        return Err(format!(
            "no allowlisted Elektrine boot secrets found in {}",
            src_dir.display()
        ));
    }

    Ok(VaultPayload {
        version: VAULT_VERSION,
        files,
        raw_seq: None,
    })
}

fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

fn write_atomic_file_0600(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing to overwrite symlink {}", dest.display()));
    }
    let parent = dest
        .parent()
        .ok_or_else(|| format!("invalid path without parent: {}", dest.display()))?;
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid filename: {}", dest.display()))?;
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("getrandom failed: {e}"))?;
    let tmp = parent.join(format!(".{file_name}.tmp.{}", HEXLOWER.encode(&rand_bytes)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);

    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("failed creating {}: {e}", tmp.display()))?;
    f.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod failed on {}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("write failed on {}: {e}", tmp.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync failed on {}: {e}", tmp.display()))?;
    drop(f);

    fs::rename(&tmp, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {} failed: {e}", tmp.display(), dest.display())
    })?;
    sync_parent_dir(dest);
    Ok(())
}

pub fn parse_ed25519_pubkey_file(pubkey_path: &Path) -> Result<VerifyingKey, String> {
    let raw = fs::read_to_string(pubkey_path).map_err(|e| {
        format!(
            "failed reading bootstrap pubkey {}: {e}",
            pubkey_path.display()
        )
    })?;
    let trimmed = raw.trim();
    let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        HEXLOWER
            .decode(trimmed.to_ascii_lowercase().as_bytes())
            .map_err(|_| "invalid hex Ed25519 bootstrap public key".to_string())?
    } else {
        BASE64
            .decode(trimmed.as_bytes())
            .map_err(|_| "invalid base64/hex Ed25519 bootstrap public key".to_string())?
    };
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Ed25519 bootstrap public key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|_| "invalid Ed25519 bootstrap public key point".to_string())
}

/// Seals allowlisted `(path, mode, raw_bytes)` entries purely from RAM into an
/// atomic `0600` hardware-bound vault without writing plaintext to any staging directory.
pub fn seal_entries_in_memory(
    entries: &[(String, u32, Zeroizing<Vec<u8>>)],
    out_path: &Path,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
) -> Result<usize, String> {
    if let Ok(meta) = fs::symlink_metadata(out_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlink vault output path: {}",
            out_path.display()
        ));
    }
    if entries.is_empty() {
        return Err("refusing to seal empty secret set".to_string());
    }

    let mut seen = BTreeSet::new();
    let mut total_bytes = 0usize;
    let mut files = Vec::with_capacity(entries.len());
    for (path, mode, data) in entries {
        if !domain.allows_path(path) {
            return Err(format!(
                "path disallowed for domain '{}': {path}",
                domain.as_str()
            ));
        }
        if !seen.insert(path.as_str()) {
            return Err(format!("duplicate secret path: {path}"));
        }
        if data.len() > MAX_FILE_BYTES {
            return Err(format!(
                "file {path} ({} bytes) exceeds MAX_FILE_BYTES",
                data.len()
            ));
        }
        total_bytes = total_bytes.saturating_add(data.len());
        if total_bytes > MAX_VAULT_BYTES {
            return Err("total boot secret size exceeds MAX_VAULT_BYTES".to_string());
        }
        files.push(VaultFile {
            path: path.clone(),
            mode: mode & 0o644,
            data_b64: BASE64.encode(data.as_slice()),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));

    let payload = VaultPayload {
        version: VAULT_VERSION,
        files,
        raw_seq: None,
    };
    let count = payload.files.len();
    let sealed_bytes = encrypt_payload_with_key_and_domain(&payload, hw, domain)?;
    write_atomic_file_0600(out_path, &sealed_bytes)?;

    let read_back = fs::read(out_path)
        .map_err(|e| format!("verification read of {} failed: {e}", out_path.display()))?;
    let verified = decrypt_payload_with_key_and_domain(&read_back, hw, domain)?;
    if verified.files.len() != count {
        return Err(format!(
            "verification mismatch: sealed {count} files, read back {}",
            verified.files.len()
        ));
    }
    Ok(count)
}

fn create_dir_all_0700_no_symlinks(dest_dir: &Path, rel_dir: &Path) -> Result<(), String> {
    ensure_no_symlink_components(dest_dir, rel_dir)?;
    let mut cur = dest_dir.to_path_buf();
    for comp in rel_dir.components() {
        if let Component::Normal(part) = comp {
            cur.push(part);
            if !cur.exists() {
                fs::create_dir(&cur).map_err(|e| format!("mkdir {} failed: {e}", cur.display()))?;
                fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("chmod 0700 {} failed: {e}", cur.display()))?;
            }
        }
    }
    Ok(())
}

pub fn unseal_to_directory_with_key(
    vault_path: &Path,
    dest_dir: &Path,
    hw: &HardwareSealingKey,
) -> Result<usize, String> {
    unseal_to_directory_with_key_and_domain(vault_path, dest_dir, hw, VaultDomain::Secrets)
}

pub fn unseal_to_directory_with_key_and_domain(
    vault_path: &Path,
    dest_dir: &Path,
    hw: &HardwareSealingKey,
    expected_domain: VaultDomain,
) -> Result<usize, String> {
    let meta = fs::symlink_metadata(vault_path)
        .map_err(|e| format!("failed to stat {}: {e}", vault_path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "vault path is not a regular file: {}",
            vault_path.display()
        ));
    }
    if meta.len() as usize > MAX_VAULT_BYTES {
        return Err(format!(
            "vault {} ({} bytes) exceeds MAX_VAULT_BYTES",
            vault_path.display(),
            meta.len()
        ));
    }

    let mut raw = Vec::with_capacity(meta.len() as usize);
    File::open(vault_path)
        .map_err(|e| format!("failed to open {}: {e}", vault_path.display()))?
        .take((MAX_VAULT_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed reading {}: {e}", vault_path.display()))?;

    unseal_bytes_to_directory_with_key_and_domain(&raw, dest_dir, hw, expected_domain)
}

pub fn unseal_bytes_to_directory_with_key_and_domain(
    raw: &[u8],
    dest_dir: &Path,
    hw: &HardwareSealingKey,
    expected_domain: VaultDomain,
) -> Result<usize, String> {
    unseal_bytes_to_directory_with_key_domain_and_seq(
        raw,
        dest_dir,
        hw,
        expected_domain,
        None,
        false,
    )
}

pub fn unseal_bytes_to_directory_with_key_domain_and_seq(
    raw: &[u8],
    dest_dir: &Path,
    hw: &HardwareSealingKey,
    expected_domain: VaultDomain,
    expected_raw_seq: Option<u64>,
    require_seq_bound: bool,
) -> Result<usize, String> {
    unseal_bytes_to_directory_with_key_domain_seq_and_binding(
        raw,
        dest_dir,
        hw,
        expected_domain,
        expected_raw_seq,
        require_seq_bound,
        BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
    )
}

pub fn unseal_bytes_to_directory_with_key_domain_seq_and_binding(
    raw: &[u8],
    dest_dir: &Path,
    hw: &HardwareSealingKey,
    expected_domain: VaultDomain,
    expected_raw_seq: Option<u64>,
    require_seq_bound: bool,
    expected_binding_mode: u8,
) -> Result<usize, String> {
    let payload = decrypt_payload_with_key_domain_seq_and_binding(
        raw,
        hw,
        expected_domain,
        expected_raw_seq,
        require_seq_bound,
        expected_binding_mode,
    )?;

    if !dest_dir.exists() {
        fs::create_dir_all(dest_dir)
            .map_err(|e| format!("failed creating dest dir {}: {e}", dest_dir.display()))?;
    }
    fs::set_permissions(dest_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {} failed: {e}", dest_dir.display()))?;

    let mut count = 0usize;
    for entry in &payload.files {
        let rel = Path::new(&entry.path);
        ensure_no_symlink_components(dest_dir, rel)?;
        if let Some(rel_parent) = rel.parent()
            && !rel_parent.as_os_str().is_empty()
        {
            create_dir_all_0700_no_symlinks(dest_dir, rel_parent)?;
        }
        let data = Zeroizing::new(
            BASE64
                .decode(entry.data_b64.as_bytes())
                .map_err(|e| format!("invalid base64 for {}: {e}", entry.path))?,
        );
        let out_path = dest_dir.join(rel);
        write_atomic_file_0600(&out_path, &data)?;
        count += 1;
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("uki_seal_{label}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_hw_key(seed: u8, meas_byte: u8) -> HardwareSealingKey {
        HardwareSealingKey {
            key: Zeroizing::new([seed; 32]),
            measurement: [meas_byte; 48],
        }
    }

    #[test]
    fn path_allowlist_accepts_only_expected_secrets_and_blocks_traversal() {
        assert!(is_allowed_secret_path("opt/elektrine-mta/mta.env"));
        assert!(is_allowed_secret_path("etc/wireguard/wg-mesh.conf"));
        assert!(is_allowed_secret_path("run/elektrine/node.env"));
        assert!(is_allowed_secret_path("run/elektrine/node.env.sig"));
        assert!(is_allowed_secret_path("etc/elektrine-node/node.env"));
        assert!(is_allowed_secret_path("etc/elektrine-node/node.env.sig"));
        assert!(is_allowed_secret_path(
            "opt/elektrine/certs/elektrine.com.key.pem"
        ));
        assert!(is_allowed_secret_path(
            "var/lib/elektrine/dkim/example.org/dkim.json"
        ));
        assert!(is_allowed_secret_path(
            "run/caddy/certificates/acme-v02.api.letsencrypt.org-directory/example.com/example.com.crt"
        ));
        assert!(is_allowed_secret_path(
            "run/caddy/acme/acme-v02.api.letsencrypt.org-directory/users/default/default.json"
        ));
        assert!(!is_allowed_secret_path("run/caddy/../../etc/shadow"));

        assert!(!is_allowed_secret_path("/etc/wireguard/wg-mesh.conf"));
        assert!(!is_allowed_secret_path("etc/../root/.ssh/authorized_keys"));
        assert!(!is_allowed_secret_path("opt/elektrine/certs/.hidden"));
        assert!(!is_allowed_secret_path(
            "etc/systemd/network/10-eth0.network"
        ));
        assert!(!is_allowed_secret_path("usr/bin/evil"));
    }

    #[test]
    fn seal_unseal_roundtrip_and_tamper_or_wrong_measurement_detection() {
        let root = temp_dir("roundtrip");
        let src = root.join("src");
        let dest = root.join("dest");
        fs::create_dir_all(src.join("opt/elektrine-mta")).unwrap();
        fs::create_dir_all(src.join("opt/elektrine/certs")).unwrap();
        fs::create_dir_all(src.join("etc/systemd/network")).unwrap();
        fs::write(
            src.join("opt/elektrine-mta/mta.env"),
            b"MONARCH_ORACLE_API_KEY=secret1\n",
        )
        .unwrap();
        fs::create_dir_all(src.join("etc/wireguard")).unwrap();
        fs::write(
            src.join("etc/wireguard/wg-mesh.conf"),
            b"[Interface]\nPrivateKey=test\n",
        )
        .unwrap();
        fs::write(
            src.join("opt/elektrine/certs/elektrine.com.key.pem"),
            b"PRIVATE KEY",
        )
        .unwrap();
        // Public network config and unknown paths must NOT be included in sealed secret vault.
        fs::write(
            src.join("etc/systemd/network/10-wan.network"),
            b"[Match]\nName=eth0\n",
        )
        .unwrap();

        let hw = fake_hw_key(0x11, 0xAA);
        let payload = collect_allowlisted_files(&src).expect("collect succeeds");
        assert_eq!(payload.files.len(), 3);

        let vault_bytes =
            encrypt_payload_with_key_and_domain(&payload, &hw, VaultDomain::Secrets).unwrap();
        assert!(!vault_bytes.windows(7).any(|w| w == b"secret1"));

        let unsealed = unseal_bytes_to_directory_with_key_and_domain(
            &vault_bytes,
            &dest,
            &hw,
            VaultDomain::Secrets,
        )
        .expect("unseal ok");
        assert_eq!(unsealed, 3);
        assert_eq!(
            fs::read(dest.join("opt/elektrine-mta/mta.env")).unwrap(),
            b"MONARCH_ORACLE_API_KEY=secret1\n"
        );
        assert!(!dest.join("etc/systemd/network/10-wan.network").exists());

        // Wrong measurement yields actionable measurement prefix mismatch diagnostic.
        let wrong_hw = fake_hw_key(0x22, 0xBB);
        let err = unseal_bytes_to_directory_with_key_and_domain(
            &vault_bytes,
            &dest,
            &wrong_hw,
            VaultDomain::Secrets,
        )
        .unwrap_err();
        assert!(err.contains("measurement prefix aaaaaaaaaaaaaaaa"));
        assert!(err.contains("current guest is bbbbbbbbbbbbbbbb"));

        // Tampered ciphertext is rejected.
        let mut tampered = vault_bytes;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(decrypt_payload_with_key(&tampered, &hw).is_err());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_symlinks_for_secret_inputs() {
        let root = temp_dir("symlinks");
        let src = root.join("src");
        let secret = root.join("outside.txt");
        fs::create_dir_all(src.join("etc")).unwrap();
        fs::write(&secret, b"outside").unwrap();
        symlink(&secret, src.join("etc/elektrine-maid-agent.env")).unwrap();

        assert!(collect_allowlisted_files(&src).is_err());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn domain_separation_isolates_vaults_and_rejects_legacy_v1_blobs() {
        let hw = fake_hw_key(0x55, 0xEE);

        let caddy_payload = VaultPayload {
            version: VAULT_VERSION,
            files: vec![VaultFile {
                path: "run/caddy/state.json".to_string(),
                mode: 0o600,
                data_b64: BASE64.encode(b"{\"acme\":true}"),
            }],
            raw_seq: None,
        };
        let kt_payload = VaultPayload {
            version: VAULT_VERSION,
            files: vec![VaultFile {
                path: "var/lib/kt-witness/state.json".to_string(),
                mode: 0o600,
                data_b64: BASE64.encode(b"{\"logs\":{}}"),
            }],
            raw_seq: None,
        };

        let caddy_blob =
            encrypt_payload_with_key_and_domain(&caddy_payload, &hw, VaultDomain::CaddyCache)
                .expect("seal caddy");
        let kt_blob =
            encrypt_payload_with_key_and_domain(&kt_payload, &hw, VaultDomain::KtWitnessState)
                .expect("seal kt");

        // Each vault decrypts cleanly under its own domain.
        assert!(
            decrypt_payload_with_key_and_domain(&caddy_blob, &hw, VaultDomain::CaddyCache).is_ok()
        );
        assert!(
            decrypt_payload_with_key_and_domain(&kt_blob, &hw, VaultDomain::KtWitnessState).is_ok()
        );

        // Cross-domain unseal MUST fail closed (blocks vault-swap attacks).
        assert!(
            decrypt_payload_with_key_and_domain(&caddy_blob, &hw, VaultDomain::Secrets).is_err()
        );
        assert!(
            decrypt_payload_with_key_and_domain(&caddy_blob, &hw, VaultDomain::KtWitnessState)
                .is_err()
        );
        assert!(decrypt_payload_with_key_and_domain(&kt_blob, &hw, VaultDomain::Secrets).is_err());
        assert!(
            decrypt_payload_with_key_and_domain(&kt_blob, &hw, VaultDomain::CaddyCache).is_err()
        );

        // Sealing secrets path into CaddyCache or KtWitnessState domain MUST fail.
        let mta_payload = VaultPayload {
            version: VAULT_VERSION,
            files: vec![VaultFile {
                path: "opt/elektrine-mta/mta.env".to_string(),
                mode: 0o600,
                data_b64: BASE64.encode(b"SECRET=1\n"),
            }],
            raw_seq: None,
        };
        assert!(
            encrypt_payload_with_key_and_domain(&mta_payload, &hw, VaultDomain::CaddyCache)
                .is_err()
        );
        assert!(
            encrypt_payload_with_key_and_domain(&mta_payload, &hw, VaultDomain::KtWitnessState)
                .is_err()
        );

        // Un-domain-separated blob (header[10] == 0) MUST be rejected across all domains.
        let plaintext = serde_json::to_vec(&mta_payload).unwrap();
        let kdf_salt = [0x12u8; 32];
        let nonce = [0x34u8; 24];
        let mut header = [0u8; VAULT_HEADER_LEN];
        header[0..8].copy_from_slice(VAULT_MAGIC);
        header[8] = VAULT_VERSION;
        header[9] = BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT;
        header[10] = 0;
        header[12..20].copy_from_slice(&hw.measurement[0..8]);
        header[20..52].copy_from_slice(&kdf_salt);
        header[52..76].copy_from_slice(&nonce);
        let mut hasher = blake3::Hasher::new_keyed(&hw.key);
        hasher.update(KDF_CONTEXT);
        hasher.update(&kdf_salt);
        hasher.update(&header[0..20]);
        let legacy_key = *hasher.finalize().as_bytes();
        let cipher = XChaCha20Poly1305::new((&legacy_key).into());
        let ct = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &plaintext,
                    aad: &header,
                },
            )
            .unwrap();
        let mut legacy_blob = Vec::new();
        legacy_blob.extend_from_slice(&header);
        legacy_blob.extend_from_slice(&ct);

        assert!(
            decrypt_payload_with_key_and_domain(&legacy_blob, &hw, VaultDomain::Secrets).is_err()
        );
        assert!(
            decrypt_payload_with_key_and_domain(&legacy_blob, &hw, VaultDomain::CaddyCache)
                .is_err()
        );
        assert!(
            decrypt_payload_with_key_and_domain(&legacy_blob, &hw, VaultDomain::KtWitnessState)
                .is_err()
        );
    }

    #[test]
    fn caddy_cache_upgrade_wrap_binding_survives_measurement_change_and_rejects_other_domains() {
        let chip_hw_old = HardwareSealingKey {
            key: Zeroizing::new([0x33u8; 32]),
            measurement: [0xAAu8; 48],
        };
        let chip_hw_new = HardwareSealingKey {
            key: Zeroizing::new([0x33u8; 32]),
            measurement: [0xBBu8; 48],
        };
        let other_chip_hw = HardwareSealingKey {
            key: Zeroizing::new([0x44u8; 32]),
            measurement: [0xBBu8; 48],
        };
        let wrap_secret = b"ess_0123456789abcdef0123456789abcdef";
        let wrong_secret = b"ess_fedcba9876543210fedcba9876543210";

        let wrapped_old = derive_wrapped_hardware_sealing_key(&chip_hw_old, wrap_secret).unwrap();
        let wrapped_new = derive_wrapped_hardware_sealing_key(&chip_hw_new, wrap_secret).unwrap();
        let wrapped_wrong_secret =
            derive_wrapped_hardware_sealing_key(&chip_hw_new, wrong_secret).unwrap();
        let wrapped_other_chip =
            derive_wrapped_hardware_sealing_key(&other_chip_hw, wrap_secret).unwrap();

        // Short wrap secrets must fail closed.
        assert!(derive_wrapped_hardware_sealing_key(&chip_hw_old, b"short").is_err());

        let caddy_payload = VaultPayload {
            version: VAULT_VERSION,
            files: vec![VaultFile {
                path: "run/caddy/certificates/acme/elektrine.com.crt".to_string(),
                mode: 0o600,
                data_b64: BASE64.encode(b"CERT-PEM"),
            }],
            raw_seq: None,
        };

        // Seal under UKI measurement A with BINDING=2, then unseal under UKI measurement B.
        let blob = encrypt_payload_with_key_domain_seq_and_binding(
            &caddy_payload,
            &wrapped_old,
            VaultDomain::CaddyCache,
            Some(7),
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        assert_eq!(
            peek_vault_binding_mode(&blob).unwrap(),
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP
        );

        let unsealed = decrypt_payload_with_key_domain_seq_and_binding(
            &blob,
            &wrapped_new,
            VaultDomain::CaddyCache,
            Some(7),
            true,
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        assert_eq!(unsealed.files.len(), 1);
        assert_eq!(
            unsealed.files[0].path,
            "run/caddy/certificates/acme/elektrine.com.crt"
        );

        // Wrong wrap secret, wrong chip key, or wrong binding mode MUST fail closed.
        assert!(
            decrypt_payload_with_key_domain_seq_and_binding(
                &blob,
                &wrapped_wrong_secret,
                VaultDomain::CaddyCache,
                Some(7),
                true,
                BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
            )
            .is_err()
        );
        assert!(
            decrypt_payload_with_key_domain_seq_and_binding(
                &blob,
                &wrapped_other_chip,
                VaultDomain::CaddyCache,
                Some(7),
                true,
                BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
            )
            .is_err()
        );
        assert!(
            decrypt_payload_with_key_domain_seq_and_binding(
                &blob,
                &wrapped_new,
                VaultDomain::CaddyCache,
                Some(7),
                true,
                BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
            )
            .is_err()
        );

        // NodeAppsState ALSO supports upgrade-wrap so sealed_nvme node state survives UKI upgrades.
        let node_apps_payload = VaultPayload {
            version: VAULT_VERSION,
            files: vec![VaultFile {
                path: "var/lib/elektrine-node-apps/social-pds/state.json".to_string(),
                mode: 0o600,
                data_b64: BASE64.encode(b"{\"posts\":[]}"),
            }],
            raw_seq: None,
        };
        let apps_blob = encrypt_payload_with_key_domain_seq_and_binding(
            &node_apps_payload,
            &wrapped_old,
            VaultDomain::NodeAppsState,
            Some(9),
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        let apps_unsealed = decrypt_payload_with_key_domain_seq_and_binding(
            &apps_blob,
            &wrapped_new,
            VaultDomain::NodeAppsState,
            Some(9),
            true,
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        assert_eq!(apps_unsealed.files.len(), 1);
        assert!(
            decrypt_payload_with_key_domain_seq_and_binding(
                &apps_blob,
                &wrapped_new,
                VaultDomain::CaddyCache,
                Some(9),
                true,
                BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
            )
            .is_err()
        );

        // MtaState and KtWitnessState also support upgrade-wrap binding when a
        // dedicated wrap secret is provisioned in their sealed env files.
        let mta_payload = VaultPayload {
            version: VAULT_VERSION,
            files: vec![VaultFile {
                path: "run/elektrine/mta-state/mx-tls.enc".to_string(),
                mode: 0o600,
                data_b64: BASE64.encode(b"sealed-enclave-mx-tls"),
            }],
            raw_seq: None,
        };
        let mta_blob = encrypt_payload_with_key_domain_seq_and_binding(
            &mta_payload,
            &wrapped_old,
            VaultDomain::MtaState,
            Some(3),
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        let mta_unsealed = decrypt_payload_with_key_domain_seq_and_binding(
            &mta_blob,
            &wrapped_new,
            VaultDomain::MtaState,
            Some(3),
            true,
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        assert_eq!(mta_unsealed.files.len(), 1);

        let kt_payload = VaultPayload {
            version: VAULT_VERSION,
            files: vec![VaultFile {
                path: "var/lib/kt-witness/state.json".to_string(),
                mode: 0o600,
                data_b64: BASE64.encode(b"{\"tree_size\":42}"),
            }],
            raw_seq: None,
        };
        let kt_blob = encrypt_payload_with_key_domain_seq_and_binding(
            &kt_payload,
            &wrapped_old,
            VaultDomain::KtWitnessState,
            Some(4),
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        let kt_unsealed = decrypt_payload_with_key_domain_seq_and_binding(
            &kt_blob,
            &wrapped_new,
            VaultDomain::KtWitnessState,
            Some(4),
            true,
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        assert_eq!(kt_unsealed.files.len(), 1);

        // Secrets MUST ALWAYS refuse upgrade-wrap binding on encrypt and decrypt.
        let secret_payload = VaultPayload {
            version: VAULT_VERSION,
            files: vec![VaultFile {
                path: "etc/elektrine-edge/env".to_string(),
                mode: 0o600,
                data_b64: BASE64.encode(b"EDGE_SITE_TOKEN=secret\n"),
            }],
            raw_seq: None,
        };
        assert!(
            encrypt_payload_with_key_domain_seq_and_binding(
                &secret_payload,
                &wrapped_old,
                VaultDomain::Secrets,
                Some(1),
                BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
            )
            .is_err()
        );
        assert!(
            decrypt_payload_with_key_domain_seq_and_binding(
                &blob,
                &wrapped_new,
                VaultDomain::Secrets,
                Some(7),
                true,
                BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
            )
            .is_err()
        );
    }

    #[test]
    fn load_caddy_wrap_secret_prefers_dedicated_key_and_rejects_symlinks() {
        let dir =
            std::env::temp_dir().join(format!("uki-seal-wrap-env-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let env_token_only = dir.join("token_only.env");
        fs::write(
            &env_token_only,
            "# comment\nEDGE_SITE_TOKEN=\"ess_token_0123456789abcdef\"\n",
        )
        .unwrap();
        // Control-plane-shared bearer tokens must never be accepted as caddy-cache wrap secrets.
        assert!(
            load_optional_caddy_wrap_secret_from_env_file(&env_token_only)
                .unwrap()
                .is_none()
        );
        assert!(load_caddy_wrap_secret_from_env_file(&env_token_only).is_err());

        let env_dedicated = dir.join("dedicated.env");
        fs::write(
            &env_dedicated,
            "EDGE_SITE_TOKEN=ess_token_0123456789abcdef\nEDGE_CADDY_CACHE_WRAP_KEY='wrap_key_998877665544332211'\n",
        )
        .unwrap();
        assert_eq!(
            load_caddy_wrap_secret_from_env_file(&env_dedicated)
                .unwrap()
                .as_slice(),
            b"wrap_key_998877665544332211"
        );

        let env_node_only = dir.join("node_only.env");
        fs::write(
            &env_node_only,
            "NODE_API_KEY=node_secret_key_0123456789abcdef\n",
        )
        .unwrap();
        assert!(
            load_optional_caddy_wrap_secret_from_env_file(&env_node_only)
                .unwrap()
                .is_none()
        );
        assert!(load_caddy_wrap_secret_from_env_file(&env_node_only).is_err());

        let env_short = dir.join("short.env");
        fs::write(&env_short, "EDGE_CADDY_CACHE_WRAP_KEY=tooshort\n").unwrap();
        assert!(load_optional_caddy_wrap_secret_from_env_file(&env_short).is_err());
        assert!(load_caddy_wrap_secret_from_env_file(&env_short).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.env");
            std::os::unix::fs::symlink(&env_dedicated, &link).unwrap();
            assert!(load_caddy_wrap_secret_from_env_file(&link).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn monarch_split_binding_requires_exact_half2_and_rejects_wrong_or_missing() {
        let base_hw = HardwareSealingKey {
            key: Zeroizing::new([0x11u8; 32]),
            measurement: [0x22u8; 48],
        };
        let half2 = [0x42u8; 32];
        let wrong_half2 = [0x43u8; 32];
        let split_hw = derive_monarch_split_hardware_sealing_key(&base_hw, &half2).unwrap();
        let wrong_split_hw =
            derive_monarch_split_hardware_sealing_key(&base_hw, &wrong_half2).unwrap();
        assert!(derive_monarch_split_hardware_sealing_key(&base_hw, &[0u8; 32]).is_err());

        let payload = VaultPayload {
            version: 1,
            files: vec![VaultFile {
                path: "etc/elektrine-edge/env".to_string(),
                mode: 0o600,
                data_b64: BASE64.encode(b"EDGE_SITE_NAME=nl-edge-01\n"),
            }],
            raw_seq: Some(1),
        };
        let sealed = encrypt_payload_with_key_domain_seq_and_binding(
            &payload,
            &split_hw,
            VaultDomain::Secrets,
            Some(1),
            BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF,
        )
        .unwrap();

        assert_eq!(
            peek_vault_binding_mode(&sealed).unwrap(),
            BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF
        );
        // Unsealing without Half 2 or with wrong Half 2 fails closed.
        assert!(
            decrypt_payload_with_key_domain_seq_and_binding(
                &sealed,
                &base_hw,
                VaultDomain::Secrets,
                Some(1),
                true,
                BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
            )
            .is_err()
        );
        assert!(
            decrypt_payload_with_key_domain_seq_and_binding(
                &sealed,
                &wrong_split_hw,
                VaultDomain::Secrets,
                Some(1),
                true,
                BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF,
            )
            .is_err()
        );
        // Exact Half 1 + Half 2 unseals cleanly.
        let opened = decrypt_payload_with_key_domain_seq_and_binding(
            &sealed,
            &split_hw,
            VaultDomain::Secrets,
            Some(1),
            true,
            BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF,
        )
        .unwrap();
        assert_eq!(opened.files.len(), 1);
        assert_eq!(opened.files[0].path, "etc/elektrine-edge/env");
    }

    #[test]
    fn process_memory_hardening_probes_report_honest_kernel_state() {
        let status = harden_process_memory_checked();
        #[cfg(unix)]
        assert!(status.rlimit_core_zero);
        #[cfg(not(target_os = "linux"))]
        {
            assert!(
                !status.dumpable_disabled,
                "must never fabricate dumpable_disabled=true on non-Linux"
            );
            assert!(
                !status.mlockall_active,
                "must never fabricate mlockall_active=true on non-Linux"
            );
        }
        let re_probed = probe_process_memory_hardening();
        assert_eq!(re_probed, status);
    }

    #[test]
    fn node_env_sig_preserved_across_raw_seal_and_raw_unseal() {
        let root = temp_dir("raw_node_env_sig");
        let img = root.join("raw-vault.img");
        {
            let f = File::create(&img).unwrap();
            f.set_len(crate::raw_store::MIN_DEVICE_BYTES + 1024 * 1024)
                .unwrap();
        }
        crate::raw_store::init_raw_store(&img, false).unwrap();

        let src = root.join("src");
        fs::create_dir_all(src.join("run/elektrine")).unwrap();
        fs::create_dir_all(src.join("etc/elektrine-node")).unwrap();
        let node_env_bytes = b"NODE_PUBLIC_ID=nod_sigtest01\nNODE_ROLES=edge_proxy\n";
        let run_sig_bytes = b"ed25519-sig-run-elektrine-node-env-payload-0123456789abcdef\n";
        let etc_sig_bytes = b"ed25519-sig-etc-elektrine-node-env-payload-fedcba9876543210\n";
        fs::write(src.join("run/elektrine/node.env"), node_env_bytes).unwrap();
        fs::write(src.join("run/elektrine/node.env.sig"), run_sig_bytes).unwrap();
        fs::write(src.join("etc/elektrine-node/node.env"), node_env_bytes).unwrap();
        fs::write(src.join("etc/elektrine-node/node.env.sig"), etc_sig_bytes).unwrap();

        let hw = fake_hw_key(0x7A, 0xCC);
        let (sealed_count, sealed_seq) =
            crate::raw_store::seal_directory_to_raw_store(&src, &img, &hw, VaultDomain::Secrets)
                .expect("raw-seal succeeds");
        assert_eq!(sealed_count, 4);
        assert_eq!(sealed_seq, 1);

        let dest = root.join("dest");
        let (unsealed_count, unsealed_seq) =
            crate::raw_store::unseal_from_raw_store(&img, &dest, &hw, VaultDomain::Secrets)
                .expect("raw-unseal succeeds");
        assert_eq!(unsealed_count, 4);
        assert_eq!(unsealed_seq, 1);
        assert_eq!(
            fs::read(dest.join("run/elektrine/node.env")).unwrap(),
            node_env_bytes
        );
        assert_eq!(
            fs::read(dest.join("run/elektrine/node.env.sig")).unwrap(),
            run_sig_bytes
        );
        assert_eq!(
            fs::read(dest.join("etc/elektrine-node/node.env")).unwrap(),
            node_env_bytes
        );
        assert_eq!(
            fs::read(dest.join("etc/elektrine-node/node.env.sig")).unwrap(),
            etc_sig_bytes
        );

        fs::remove_dir_all(&root).unwrap();
    }
}
