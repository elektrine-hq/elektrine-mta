use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::sev_snp::HardwareSealingKey;

pub const VAULT_MAGIC: &[u8; 8] = b"ELKUKI01";
pub const VAULT_VERSION: u8 = 1;
pub const BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT: u8 = 1;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultDomain {
    Secrets,
    CaddyCache,
    KtWitnessState,
    NodeAppsState,
}

impl VaultDomain {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "secrets" | "boot-secrets" => Ok(Self::Secrets),
            "caddy-cache" | "caddy" => Ok(Self::CaddyCache),
            "kt-witness-state" | "kt-witness" => Ok(Self::KtWitnessState),
            "node-apps-state" | "node-apps" => Ok(Self::NodeAppsState),
            other => Err(format!(
                "unsupported vault domain '{other}' (expected secrets, caddy-cache, kt-witness-state, or node-apps-state)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secrets => "secrets",
            Self::CaddyCache => "caddy-cache",
            Self::KtWitnessState => "kt-witness-state",
            Self::NodeAppsState => "node-apps-state",
        }
    }

    pub fn tag_byte(self) -> u8 {
        match self {
            Self::Secrets => DOMAIN_TAG_SECRETS,
            Self::CaddyCache => DOMAIN_TAG_CADDY_CACHE,
            Self::KtWitnessState => DOMAIN_TAG_KT_WITNESS_STATE,
            Self::NodeAppsState => DOMAIN_TAG_NODE_APPS_STATE,
        }
    }

    pub fn kdf_info(self) -> &'static [u8] {
        match self {
            Self::Secrets => b"elektrine-uki-seal-v2:domain:secrets\0",
            Self::CaddyCache => b"elektrine-uki-seal-v2:domain:caddy-cache\0",
            Self::KtWitnessState => b"elektrine-uki-seal-v2:domain:kt-witness-state\0",
            Self::NodeAppsState => b"elektrine-uki-seal-v2:domain:node-apps-state\0",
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
        }
    }
}

/// Hardens the `uki-seal` process against core dumps and ptrace memory inspection.
pub fn harden_process_memory() {
    #[cfg(unix)]
    {
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `setrlimit(RLIMIT_CORE, 0)` takes a valid POD `libc::rlimit`.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) };
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` takes plain scalar arguments.
        let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    }
}
const BOOTSTRAP_MARKER_FILE: &str = "elektrine-uki-seal-bootstrap";
const BOOTSTRAP_MANIFEST_FILE: &str = "elektrine-uki-bootstrap.sig.json";
pub const BOOTSTRAP_MANIFEST_VERSION: &str = "elektrine-uki-bootstrap-v1";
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
    "etc/wireguard/wg-mesh.conf",
    "opt/elektrine-mta/mta.env",
    "opt/elektrine-monarch/monarch.env",
    "run/elektrine/node.env",
];

pub const SUBTREE_ALLOWLIST: &[&str] = &[
    "opt/elektrine/certs/",
    "opt/elektrine-mta/dkim/",
    "var/lib/elektrine/dkim/",
    "var/lib/kt-witness/",
    "var/lib/elektrine-node-apps/",
    "run/caddy/",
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
    header[9] = BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT;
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
    if header[9] != BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT {
        return Err(format!("unsupported vault binding mode {}", header[9]));
    }

    let header_domain_tag = header[10];
    let header_flags = header[11];
    if header_flags != 0 && header_flags != VAULT_FLAG_SEQ_BOUND {
        return Err(format!("unsupported vault header flags 0x{header_flags:02x}"));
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
    if is_seq_bound
        && let Some(seq) = expected_raw_seq
    {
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
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    if let Ok(meta) = fs::symlink_metadata(&tmp)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing symlink temp path {}", tmp.display()));
    }

    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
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

#[derive(Serialize, Deserialize)]
pub struct SignedBootstrapFile {
    pub path: String,
    pub blake3: String,
}

#[derive(Serialize, Deserialize)]
pub struct SignedBootstrapManifest {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uki_measurement: Option<String>,
    pub files: Vec<SignedBootstrapFile>,
    pub signature: String,
}

pub fn bootstrap_manifest_canonical_payload(files: &[(String, String)]) -> String {
    bootstrap_manifest_canonical_payload_with_meta(files, None, None, None)
}

pub fn bootstrap_manifest_canonical_payload_with_meta(
    files: &[(String, String)],
    node_id: Option<&str>,
    expires_at: Option<u64>,
    uki_measurement: Option<&str>,
) -> String {
    let mut sorted = files.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::with_capacity(256);
    out.push_str(BOOTSTRAP_MANIFEST_VERSION);
    out.push('\n');
    if let Some(nid) = node_id {
        out.push_str("meta.node_id=");
        out.push_str(nid.trim());
        out.push('\n');
    }
    if let Some(exp) = expires_at {
        out.push_str(&format!("meta.expires_at={exp}\n"));
    }
    if let Some(meas) = uki_measurement {
        out.push_str("meta.uki_measurement=");
        out.push_str(&meas.trim().to_ascii_lowercase());
        out.push('\n');
    }
    for (path, digest) in sorted {
        out.push_str(&path);
        out.push('=');
        out.push_str(&digest);
        out.push('\n');
    }
    out
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_valid_node_id(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn extract_staged_node_id(src_dir: &Path) -> Option<String> {
    const CANDIDATES: &[(&str, &str)] = &[
        ("run/elektrine/node.env", "NODE_PUBLIC_ID="),
        ("etc/elektrine-node/node.env", "NODE_PUBLIC_ID="),
        ("etc/elektrine-edge/env", "EDGE_SITE_NAME="),
        ("opt/elektrine-mta/mta.env", "ELEKTRINE_MX_HOSTNAME="),
        ("etc/elektrine-maid-agent.env", "NODE_NAME="),
        ("etc/elektrine-kt-witness.env", "KT_WITNESS_NAME="),
        ("opt/elektrine-monarch/monarch.env", "ELEKTRINE_MX_HOSTNAME="),
    ];
    for (rel, prefix) in CANDIDATES {
        let p = src_dir.join(rel);
        if let Ok((bytes, _)) = read_regular_file_bounded(&p)
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            for line in text.lines() {
                if let Some(val) = line.trim().strip_prefix(prefix) {
                    let clean = val.trim().trim_matches('"').trim_matches('\'');
                    if !clean.is_empty() {
                        return Some(clean.to_string());
                    }
                }
            }
        }
    }
    None
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

/// Verifies that every allowlisted file in `src_dir` matches the offline-signed
/// `elektrine-uki-bootstrap-v1` manifest under `pubkey_path` (no tampered,
/// missing, or extra unsigned files).
pub fn verify_signed_bootstrap_manifest(
    src_dir: &Path,
    manifest_path: &Path,
    pubkey_path: &Path,
) -> Result<usize, String> {
    verify_signed_bootstrap_manifest_with_context(
        src_dir,
        manifest_path,
        pubkey_path,
        None,
        None,
        current_unix_secs(),
    )
}

/// Verifies an offline-signed bootstrap manifest including optional `node_id`,
/// `expires_at`, and `uki_measurement` bindings when present in the manifest.
pub fn verify_signed_bootstrap_manifest_with_context(
    src_dir: &Path,
    manifest_path: &Path,
    pubkey_path: &Path,
    expected_node_id: Option<&str>,
    current_measurement: Option<&[u8; 48]>,
    now_unix: u64,
) -> Result<usize, String> {
    let vk = parse_ed25519_pubkey_file(pubkey_path)?;
    let (raw_manifest, _) = read_regular_file_bounded(manifest_path)?;
    let manifest: SignedBootstrapManifest = serde_json::from_slice(&raw_manifest)
        .map_err(|e| format!("invalid bootstrap manifest JSON: {e}"))?;
    if manifest.version != BOOTSTRAP_MANIFEST_VERSION {
        return Err(format!(
            "unsupported bootstrap manifest version: {}",
            manifest.version
        ));
    }
    if manifest.files.is_empty() {
        return Err("signed bootstrap manifest contains no files".to_string());
    }

    let exp = manifest
        .expires_at
        .ok_or_else(|| "signed bootstrap manifest is missing required expires_at".to_string())?;
    if now_unix < MIN_BOOTSTRAP_UNIX_SECS {
        return Err(format!(
            "refusing signed bootstrap manifest: system clock ({now_unix}) is behind minimum safe epoch ({MIN_BOOTSTRAP_UNIX_SECS}); possible hypervisor RTC rollback"
        ));
    }
    if exp == 0 || now_unix > exp {
        return Err(format!(
            "signed bootstrap manifest expired (expires_at={exp}, now={now_unix})"
        ));
    }

    let manifest_node_id = match manifest.node_id.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if !is_valid_node_id(trimmed) {
                return Err(format!("invalid node_id in bootstrap manifest: {trimmed}"));
            }
            Some(trimmed)
        }
        None => None,
    };

    let manifest_measurement = match manifest.uki_measurement.as_deref() {
        Some(raw) => {
            let norm = raw.trim().to_ascii_lowercase();
            if norm.len() != 96 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid uki_measurement in bootstrap manifest (expected 96 hex chars)".to_string());
            }
            Some(norm)
        }
        None => None,
    };

    let mut manifest_pairs: Vec<(String, String)> = Vec::with_capacity(manifest.files.len());
    let mut seen_paths = BTreeSet::new();
    for entry in &manifest.files {
        if !is_allowed_secret_path(&entry.path) {
            return Err(format!(
                "signed bootstrap manifest references disallowed path: {}",
                entry.path
            ));
        }
        if !seen_paths.insert(entry.path.clone()) {
            return Err(format!(
                "duplicate path in signed bootstrap manifest: {}",
                entry.path
            ));
        }
        let digest = entry.blake3.trim().to_ascii_lowercase();
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid blake3 digest for {}", entry.path));
        }
        manifest_pairs.push((entry.path.clone(), digest));
    }

    let sig_bytes = BASE64
        .decode(manifest.signature.trim().as_bytes())
        .map_err(|_| "invalid base64 bootstrap manifest signature".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "bootstrap manifest Ed25519 signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let canonical = bootstrap_manifest_canonical_payload_with_meta(
        &manifest_pairs,
        manifest_node_id,
        manifest.expires_at,
        manifest_measurement.as_deref(),
    );
    vk.verify_strict(canonical.as_bytes(), &sig)
        .map_err(|_| "bootstrap manifest Ed25519 signature verification failed".to_string())?;

    if let Some(expected_meas) = manifest_measurement.as_deref()
        && let Some(actual_meas) = current_measurement
    {
        let actual_hex = HEXLOWER.encode(actual_meas);
        if !constant_time_eq_bytes(expected_meas.as_bytes(), actual_hex.as_bytes()) {
            return Err(format!(
                "bootstrap manifest uki_measurement mismatch (expected {expected_meas}, current guest {actual_hex})"
            ));
        }
    }

    if let Some(manifest_nid) = manifest_node_id {
        let actual_nid = expected_node_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| extract_staged_node_id(src_dir));
        match actual_nid {
            Some(actual) if actual == manifest_nid => {}
            Some(actual) => {
                return Err(format!(
                    "bootstrap manifest node_id mismatch (expected {manifest_nid}, got {actual})"
                ));
            }
            None => {
                return Err(format!(
                    "bootstrap manifest node_id={manifest_nid} could not be verified against staged node identity"
                ));
            }
        }
    }

    let payload = collect_allowlisted_files(src_dir)?;
    let mut actual_pairs: Vec<(String, String)> = Vec::with_capacity(payload.files.len());
    for file in &payload.files {
        let mut raw = BASE64
            .decode(file.data_b64.as_bytes())
            .map_err(|_| format!("invalid base64 staged file {}", file.path))?;
        let digest = HEXLOWER.encode(blake3::hash(&raw).as_bytes());
        raw.zeroize();
        actual_pairs.push((file.path.clone(), digest));
    }
    manifest_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    actual_pairs.sort_by(|a, b| a.0.cmp(&b.0));

    if actual_pairs != manifest_pairs {
        return Err(
            "staged bootstrap secrets do not match offline-signed bootstrap manifest".to_string(),
        );
    }

    Ok(actual_pairs.len())
}

pub fn seal_directory_with_key(
    src_dir: &Path,
    out_path: &Path,
    hw: &HardwareSealingKey,
) -> Result<usize, String> {
    seal_directory_with_key_and_domain(src_dir, out_path, hw, VaultDomain::Secrets)
}

pub fn seal_directory_with_key_and_domain(
    src_dir: &Path,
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
    let payload = collect_allowlisted_files(src_dir)?;
    let count = payload.files.len();
    let sealed_bytes = encrypt_payload_with_key_and_domain(&payload, hw, domain)?;
    write_atomic_file_0600(out_path, &sealed_bytes)?;

    // Read back from disk and verify AEAD decryption + file count before declaring success.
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
    unseal_bytes_to_directory_with_key_domain_and_seq(raw, dest_dir, hw, expected_domain, None, false)
}

pub fn unseal_bytes_to_directory_with_key_domain_and_seq(
    raw: &[u8],
    dest_dir: &Path,
    hw: &HardwareSealingKey,
    expected_domain: VaultDomain,
    expected_raw_seq: Option<u64>,
    require_seq_bound: bool,
) -> Result<usize, String> {
    let payload = decrypt_payload_with_key_domain_and_seq(
        raw,
        hw,
        expected_domain,
        expected_raw_seq,
        require_seq_bound,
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

fn shred_regular_file(path: &Path) -> Result<bool, String> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Ok(false);
    }
    let len = meta.len() as usize;
    if len > 0 {
        let mut open_opts = OpenOptions::new();
        open_opts.write(true);
        #[cfg(unix)]
        {
            open_opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = open_opts
            .open(path)
            .map_err(|e| format!("open for shred {} failed: {e}", path.display()))?;
        if !f
            .metadata()
            .map_err(|e| format!("fstat for shred {} failed: {e}", path.display()))?
            .file_type()
            .is_file()
        {
            return Ok(false);
        }

        // Pass 1: random bytes; Pass 2: zeros.
        let mut buf = vec![0u8; len.min(64 * 1024)];
        for pass in 0..2 {
            f.seek(SeekFrom::Start(0))
                .map_err(|e| format!("seek failed on {}: {e}", path.display()))?;
            let mut rem = len;
            while rem > 0 {
                let n = rem.min(buf.len());
                if pass == 0 {
                    getrandom::fill(&mut buf[..n])
                        .map_err(|e| format!("getrandom shred failed: {e}"))?;
                } else {
                    buf[..n].fill(0);
                }
                f.write_all(&buf[..n])
                    .map_err(|e| format!("shred write failed on {}: {e}", path.display()))?;
                rem -= n;
            }
            f.sync_all()
                .map_err(|e| format!("shred sync failed on {}: {e}", path.display()))?;
        }
    }
    fs::remove_file(path).map_err(|e| format!("remove failed for {}: {e}", path.display()))?;
    Ok(true)
}

fn shred_subtree_regular_files(root_dir: &Path, subtree_rel: &str) -> Result<usize, String> {
    let base_path = root_dir.join(subtree_rel.trim_end_matches('/'));
    let Ok(base_meta) = fs::symlink_metadata(&base_path) else {
        return Ok(0);
    };
    if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
        return Ok(0);
    }

    let mut count = 0usize;
    let mut stack = vec![(base_path, 0usize)];
    while let Some((dir_path, depth)) = stack.pop() {
        if depth >= 6 {
            continue;
        }
        let entries = fs::read_dir(&dir_path)
            .map_err(|e| format!("read_dir failed for {}: {e}", dir_path.display()))?;
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                stack.push((p, depth + 1));
            } else if meta.file_type().is_file() && shred_regular_file(&p)? {
                count += 1;
            }
        }
    }
    Ok(count)
}

/// Overwrites (random + zero passes + sync) and unlinks all plaintext boot
/// secrets and the one-time bootstrap marker under `root_dir`, leaving
/// `elektrine-sealed-secrets.bin` and public network unit files untouched.
pub fn shred_plaintext_secrets(root_dir: &Path) -> Result<usize, String> {
    let mut shredded = 0usize;

    for exact in EXACT_ALLOWLIST {
        if shred_regular_file(&root_dir.join(exact))? {
            shredded += 1;
        }
    }
    for subtree in SUBTREE_ALLOWLIST {
        shredded += shred_subtree_regular_files(root_dir, subtree)?;
    }

    if shred_regular_file(&root_dir.join(BOOTSTRAP_MARKER_FILE))? {
        shredded += 1;
    }
    if shred_regular_file(&root_dir.join(BOOTSTRAP_MANIFEST_FILE))? {
        shredded += 1;
    }

    Ok(shredded)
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
        let vault_path = root.join("elektrine-sealed-secrets.bin");
        let count = seal_directory_with_key(&src, &vault_path, &hw).expect("seal succeeds");
        assert_eq!(count, 3);

        let vault_bytes = fs::read(&vault_path).unwrap();
        assert!(!vault_bytes.windows(7).any(|w| w == b"secret1"));

        let unsealed = unseal_to_directory_with_key(&vault_path, &dest, &hw).expect("unseal ok");
        assert_eq!(unsealed, 3);
        assert_eq!(
            fs::read(dest.join("opt/elektrine-mta/mta.env")).unwrap(),
            b"MONARCH_ORACLE_API_KEY=secret1\n"
        );
        assert!(!dest.join("etc/systemd/network/10-wan.network").exists());

        // Wrong measurement yields actionable measurement prefix mismatch diagnostic.
        let wrong_hw = fake_hw_key(0x22, 0xBB);
        let err = unseal_to_directory_with_key(&vault_path, &dest, &wrong_hw).unwrap_err();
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
    fn shred_removes_plaintext_secrets_while_preserving_vault_and_network() {
        let root = temp_dir("shred");
        fs::create_dir_all(root.join("opt/elektrine-mta")).unwrap();
        fs::create_dir_all(root.join("var/lib/elektrine/dkim/example.com")).unwrap();
        fs::create_dir_all(root.join("etc/systemd/network")).unwrap();
        fs::write(root.join("opt/elektrine-mta/mta.env"), b"SECRET=1\n").unwrap();
        fs::write(
            root.join("var/lib/elektrine/dkim/example.com/dkim.json"),
            b"{}",
        )
        .unwrap();
        fs::write(root.join("elektrine-uki-seal-bootstrap"), b"").unwrap();
        fs::write(root.join("elektrine-sealed-secrets.bin"), b"vault-data").unwrap();
        fs::write(
            root.join("etc/systemd/network/10-wan.network"),
            b"[Network]\nDHCP=yes\n",
        )
        .unwrap();

        let shredded = shred_plaintext_secrets(&root).expect("shred ok");
        assert_eq!(shredded, 3);
        assert!(!root.join("opt/elektrine-mta/mta.env").exists());
        assert!(
            !root
                .join("var/lib/elektrine/dkim/example.com/dkim.json")
                .exists()
        );
        assert!(!root.join("elektrine-uki-seal-bootstrap").exists());
        assert!(root.join("elektrine-sealed-secrets.bin").exists());
        assert!(root.join("etc/systemd/network/10-wan.network").exists());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_symlinks_for_vault_and_secret_inputs() {
        let root = temp_dir("symlinks");
        let src = root.join("src");
        let secret = root.join("outside.txt");
        fs::create_dir_all(src.join("etc")).unwrap();
        fs::write(&secret, b"outside").unwrap();
        symlink(&secret, src.join("etc/elektrine-maid-agent.env")).unwrap();

        let hw = fake_hw_key(0x33, 0xCC);
        let vault_path = root.join("elektrine-sealed-secrets.bin");
        assert!(seal_directory_with_key(&src, &vault_path, &hw).is_err());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn signed_bootstrap_manifest_verifies_exact_files_and_rejects_tampering() {
        use ed25519_dalek::{Signer, SigningKey};

        let root = temp_dir("signed_bootstrap");
        let src = root.join("src");
        fs::create_dir_all(src.join("opt/elektrine-mta")).unwrap();
        fs::create_dir_all(src.join("etc/wireguard")).unwrap();
        let mta_bytes = b"MONARCH_ORACLE_API_KEY=real\n";
        let wg_bytes = b"[Interface]\nPrivateKey=abc\n";
        fs::write(src.join("opt/elektrine-mta/mta.env"), mta_bytes).unwrap();
        fs::write(src.join("etc/wireguard/wg-mesh.conf"), wg_bytes).unwrap();

        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let pubkey_path = root.join("uki-bootstrap-pubkey.ed25519");
        fs::write(
            &pubkey_path,
            format!(
                "{}\n",
                BASE64.encode(signing_key.verifying_key().as_bytes())
            ),
        )
        .unwrap();

        let pairs = vec![
            (
                "opt/elektrine-mta/mta.env".to_string(),
                HEXLOWER.encode(blake3::hash(mta_bytes).as_bytes()),
            ),
            (
                "etc/wireguard/wg-mesh.conf".to_string(),
                HEXLOWER.encode(blake3::hash(wg_bytes).as_bytes()),
            ),
        ];
        let future_exp = current_unix_secs() + 3600;
        let canonical = bootstrap_manifest_canonical_payload_with_meta(
            &pairs,
            None,
            Some(future_exp),
            None,
        );
        let sig = signing_key.sign(canonical.as_bytes());
        let manifest = SignedBootstrapManifest {
            version: BOOTSTRAP_MANIFEST_VERSION.to_string(),
            node_id: None,
            expires_at: Some(future_exp),
            uki_measurement: None,
            files: pairs
                .clone()
                .into_iter()
                .map(|(path, blake3)| SignedBootstrapFile { path, blake3 })
                .collect(),
            signature: BASE64.encode(&sig.to_bytes()),
        };
        let manifest_path = src.join(BOOTSTRAP_MANIFEST_FILE);
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        let count = verify_signed_bootstrap_manifest(&src, &manifest_path, &pubkey_path)
            .expect("valid signed bootstrap manifest verifies");
        assert_eq!(count, 2);

        // Non-expiring manifest (missing expires_at) MUST fail closed.
        let non_expiring_canonical = bootstrap_manifest_canonical_payload(&pairs);
        let non_expiring_sig = signing_key.sign(non_expiring_canonical.as_bytes());
        let non_expiring_manifest = SignedBootstrapManifest {
            version: BOOTSTRAP_MANIFEST_VERSION.to_string(),
            node_id: None,
            expires_at: None,
            uki_measurement: None,
            files: pairs
                .into_iter()
                .map(|(path, blake3)| SignedBootstrapFile { path, blake3 })
                .collect(),
            signature: BASE64.encode(&non_expiring_sig.to_bytes()),
        };
        let non_expiring_path = root.join("non-expiring.sig.json");
        fs::write(
            &non_expiring_path,
            serde_json::to_vec(&non_expiring_manifest).unwrap(),
        )
        .unwrap();
        let err =
            verify_signed_bootstrap_manifest(&src, &non_expiring_path, &pubkey_path).unwrap_err();
        assert!(err.contains("missing required expires_at"));

        // Tampering with a secret file must fail closed.
        fs::write(
            src.join("opt/elektrine-mta/mta.env"),
            b"MONARCH_ORACLE_API_KEY=rogue\n",
        )
        .unwrap();
        assert!(verify_signed_bootstrap_manifest(&src, &manifest_path, &pubkey_path).is_err());

        // Restore original file, add an extra unsigned secret -> must fail closed.
        fs::write(src.join("opt/elektrine-mta/mta.env"), mta_bytes).unwrap();
        fs::create_dir_all(src.join("opt/elektrine/certs")).unwrap();
        fs::write(
            src.join("opt/elektrine/certs/elektrine.com.key.pem"),
            b"EXTRA",
        )
        .unwrap();
        assert!(verify_signed_bootstrap_manifest(&src, &manifest_path, &pubkey_path).is_err());
        fs::remove_file(src.join("opt/elektrine/certs/elektrine.com.key.pem")).unwrap();

        // Wrong pubkey must fail closed.
        let other_key = SigningKey::from_bytes(&[0x99u8; 32]);
        let wrong_pubkey_path = root.join("wrong-pubkey.ed25519");
        fs::write(
            &wrong_pubkey_path,
            BASE64.encode(other_key.verifying_key().as_bytes()),
        )
        .unwrap();
        assert!(
            verify_signed_bootstrap_manifest(&src, &manifest_path, &wrong_pubkey_path).is_err()
        );

        // Shredding plaintext secrets also removes the bootstrap signature manifest.
        let shredded = shred_plaintext_secrets(&src).expect("shred ok");
        assert_eq!(shredded, 3);
        assert!(!manifest_path.exists());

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
    fn signed_bootstrap_manifest_validates_node_id_expires_at_and_uki_measurement() {
        use ed25519_dalek::{Signer, SigningKey};

        let root = temp_dir("signed_bootstrap_meta");
        let src = root.join("src");
        fs::create_dir_all(src.join("run/elektrine")).unwrap();
        let node_env_bytes = b"NODE_PUBLIC_ID=nod_deadbeef1234\n";
        fs::write(src.join("run/elektrine/node.env"), node_env_bytes).unwrap();

        let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
        let pubkey_path = root.join("uki-bootstrap-pubkey.ed25519");
        fs::write(
            &pubkey_path,
            BASE64.encode(signing_key.verifying_key().as_bytes()),
        )
        .unwrap();

        let meas = [0xABu8; 48];
        let meas_hex = HEXLOWER.encode(&meas);
        let pairs = vec![(
            "run/elektrine/node.env".to_string(),
            HEXLOWER.encode(blake3::hash(node_env_bytes).as_bytes()),
        )];
        let canonical = bootstrap_manifest_canonical_payload_with_meta(
            &pairs,
            Some("nod_deadbeef1234"),
            Some(2_000_000_000),
            Some(&meas_hex),
        );
        let sig = signing_key.sign(canonical.as_bytes());
        let manifest = SignedBootstrapManifest {
            version: BOOTSTRAP_MANIFEST_VERSION.to_string(),
            node_id: Some("nod_deadbeef1234".to_string()),
            expires_at: Some(2_000_000_000),
            uki_measurement: Some(meas_hex),
            files: pairs
                .into_iter()
                .map(|(path, blake3)| SignedBootstrapFile { path, blake3 })
                .collect(),
            signature: BASE64.encode(&sig.to_bytes()),
        };
        let manifest_path = root.join("manifest.sig.json");
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        assert!(
            verify_signed_bootstrap_manifest_with_context(
                &src,
                &manifest_path,
                &pubkey_path,
                Some("nod_deadbeef1234"),
                Some(&meas),
                1_999_999_000,
            )
            .is_ok()
        );

        // Expired manifest MUST fail closed.
        assert!(
            verify_signed_bootstrap_manifest_with_context(
                &src,
                &manifest_path,
                &pubkey_path,
                Some("nod_deadbeef1234"),
                Some(&meas),
                2_000_000_001,
            )
            .is_err()
        );

        // Hypervisor RTC rollback behind minimum safe epoch MUST fail closed.
        let rtc_err = verify_signed_bootstrap_manifest_with_context(
            &src,
            &manifest_path,
            &pubkey_path,
            Some("nod_deadbeef1234"),
            Some(&meas),
            1_500_000_000,
        )
        .unwrap_err();
        assert!(rtc_err.contains("minimum safe epoch"), "{rtc_err}");

        // Mismatched UKI launch measurement MUST fail closed.
        let wrong_meas = [0xCDu8; 48];
        assert!(
            verify_signed_bootstrap_manifest_with_context(
                &src,
                &manifest_path,
                &pubkey_path,
                Some("nod_deadbeef1234"),
                Some(&wrong_meas),
                1_999_999_000,
            )
            .is_err()
        );

        // Mismatched node_id MUST fail closed.
        assert!(
            verify_signed_bootstrap_manifest_with_context(
                &src,
                &manifest_path,
                &pubkey_path,
                Some("nod_other_node"),
                Some(&meas),
                1_999_999_000,
            )
            .is_err()
        );

        fs::remove_dir_all(&root).unwrap();
    }
}
