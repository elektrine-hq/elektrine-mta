//! Raw block-device A/B double-buffered vault store (`ELKRAW01`).
//!
//! Eliminates mounting an untrusted host-controlled `ext4` filesystem inside
//! the AMD SEV-SNP guest kernel (Ring 0). All sealed vaults (`secrets`,
//! `kt-witness-state`, `caddy-cache`) and non-secret boot metadata (`node_id`
//! and validated static network unit contents) are read and written purely in
//! userspace at fixed, bounds-checked offsets with BLAKE3 frame integrity and
//! A/B monotonic sequence numbers, wrapping `ELKUKI01` SEV-SNP AEAD blobs.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::sev_snp::HardwareSealingKey;
use crate::vault::{
    BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT, VaultDomain, collect_allowlisted_files,
    decrypt_payload_with_key_domain_seq_and_binding,
    encrypt_payload_with_key_domain_seq_and_binding, peek_vault_binding_mode,
    unseal_bytes_to_directory_with_key_domain_seq_and_binding,
};

pub const RAW_SUPER_MAGIC: &[u8; 8] = b"ELKRAW01";
pub const RAW_SUPER_VERSION: u8 = 1;
pub const RAW_SLOT_MAGIC: &[u8; 8] = b"ELKSLT01";
pub const RAW_META_MAGIC: &[u8; 8] = b"ELKMTA01";

pub const SUPERBLOCK_LEN: usize = 4096;
pub const META_OFFSET: u64 = 4096;
pub const META_MAX_BYTES: usize = 65536 - 64;

pub const SLOT_HALF_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB legacy half-slot (8 MiB A/B per domain)
pub const LARGE_SLOT_HALF_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB half-slot (32 MiB A/B per domain, matches MAX_VAULT_BYTES)
pub const SLOT_HEADER_BYTES: usize = 64;
pub const SLOT_MAX_PAYLOAD_BYTES: usize = (SLOT_HALF_BYTES as usize) - SLOT_HEADER_BYTES;

pub const SECRETS_SLOT_OFFSET: u64 = 1024 * 1024; // 1 MiB .. 9 MiB (legacy)
pub const KT_WITNESS_SLOT_OFFSET: u64 = SECRETS_SLOT_OFFSET + 2 * SLOT_HALF_BYTES; // 9 MiB .. 17 MiB
pub const CADDY_CACHE_SLOT_OFFSET: u64 = KT_WITNESS_SLOT_OFFSET + 2 * SLOT_HALF_BYTES; // 17 MiB .. 25 MiB
pub const NODE_APPS_STATE_SLOT_OFFSET: u64 = CADDY_CACHE_SLOT_OFFSET + 2 * SLOT_HALF_BYTES; // 25 MiB .. 33 MiB
pub const MTA_STATE_SLOT_OFFSET: u64 = NODE_APPS_STATE_SLOT_OFFSET + 2 * SLOT_HALF_BYTES; // 33 MiB .. 41 MiB
pub const MONARCH_STATE_SLOT_OFFSET: u64 = MTA_STATE_SLOT_OFFSET + 2 * SLOT_HALF_BYTES; // 41 MiB .. 49 MiB
pub const MIN_DEVICE_BYTES: u64 = MONARCH_STATE_SLOT_OFFSET + 2 * SLOT_HALF_BYTES; // 49 MiB
pub const LARGE_MIN_DEVICE_BYTES: u64 = SECRETS_SLOT_OFFSET + 12 * LARGE_SLOT_HALF_BYTES; // 193 MiB

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawNodeMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Optional validated `systemd-networkd` `.network` unit content (keyed by filename).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_units: Vec<RawNetworkUnit>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawNetworkUnit {
    pub filename: String,
    pub content: String,
}

fn slot_offsets_for_stride(domain: VaultDomain, stride: u64) -> (u64, u64) {
    let idx: u64 = match domain {
        VaultDomain::Secrets => 0,
        VaultDomain::KtWitnessState => 1,
        VaultDomain::CaddyCache => 2,
        VaultDomain::NodeAppsState => 3,
        VaultDomain::MtaState => 4,
        VaultDomain::MonarchState => 5,
    };
    let base = SECRETS_SLOT_OFFSET + idx * 2 * stride;
    (base, base + stride)
}

fn slot_max_payload_for_stride(stride: u64) -> usize {
    (stride as usize).saturating_sub(SLOT_HEADER_BYTES)
}

fn build_superblock_with_stride(stride: u64) -> [u8; SUPERBLOCK_LEN] {
    let mut sb = [0u8; SUPERBLOCK_LEN];
    sb[0..8].copy_from_slice(RAW_SUPER_MAGIC);
    sb[8] = RAW_SUPER_VERSION;
    sb[12..16].copy_from_slice(&(stride as u32).to_le_bytes());
    let digest = blake3::hash(&sb[0..32]);
    sb[32..64].copy_from_slice(digest.as_bytes());
    sb
}

fn verify_superblock(sb: &[u8; SUPERBLOCK_LEN]) -> Result<u64, String> {
    if &sb[0..8] != RAW_SUPER_MAGIC {
        return Err("device does not carry ELKRAW01 raw vault superblock".to_string());
    }
    if sb[8] != RAW_SUPER_VERSION {
        return Err(format!("unsupported ELKRAW01 version {}", sb[8]));
    }
    let stride = u32::from_le_bytes([sb[12], sb[13], sb[14], sb[15]]) as u64;
    if stride != SLOT_HALF_BYTES && stride != LARGE_SLOT_HALF_BYTES {
        return Err(format!(
            "unexpected ELKRAW01 slot stride {stride} (expected {SLOT_HALF_BYTES} or {LARGE_SLOT_HALF_BYTES})"
        ));
    }
    let expected = blake3::hash(&sb[0..32]);
    if !bool::from(sb[32..64].ct_eq(expected.as_bytes())) {
        return Err("ELKRAW01 superblock integrity check failed".to_string());
    }
    Ok(stride)
}

pub fn probe_raw_store_stride(device: &Path) -> Result<u64, String> {
    let mut f = File::open(device)
        .map_err(|e| format!("failed to open raw vault device {}: {e}", device.display()))?;
    let mut sb = [0u8; SUPERBLOCK_LEN];
    f.read_exact(&mut sb)
        .map_err(|e| format!("failed to read superblock from {}: {e}", device.display()))?;
    verify_superblock(&sb)
}

pub fn probe_raw_store(device: &Path) -> Result<(), String> {
    probe_raw_store_stride(device).map(|_| ())
}

pub fn init_raw_store(device: &Path, force: bool) -> Result<(), String> {
    if !force && probe_raw_store(device).is_ok() {
        return Err(format!(
            "{} is already initialized as ELKRAW01 (pass --force to reinitialize)",
            device.display()
        ));
    }
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(device)
        .map_err(|e| format!("failed opening {} for write: {e}", device.display()))?;
    let len = f
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("failed sizing {}: {e}", device.display()))?;
    if len < MIN_DEVICE_BYTES {
        return Err(format!(
            "raw vault device {} is too small ({len} bytes; need at least {MIN_DEVICE_BYTES} bytes)",
            device.display()
        ));
    }

    let stride = if len >= LARGE_MIN_DEVICE_BYTES {
        LARGE_SLOT_HALF_BYTES
    } else {
        SLOT_HALF_BYTES
    };
    let sb = build_superblock_with_stride(stride);
    f.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek superblock failed: {e}"))?;
    f.write_all(&sb)
        .map_err(|e| format!("write superblock failed: {e}"))?;

    // Clear the first 64 bytes of meta and each A/B half-slot header so stale
    // pre-existing garbage cannot look like valid frames.
    let zero_hdr = [0u8; SLOT_HEADER_BYTES];
    let mut header_offsets = vec![META_OFFSET];
    for domain in [
        VaultDomain::Secrets,
        VaultDomain::KtWitnessState,
        VaultDomain::CaddyCache,
        VaultDomain::NodeAppsState,
        VaultDomain::MtaState,
        VaultDomain::MonarchState,
    ] {
        let (off_a, off_b) = slot_offsets_for_stride(domain, stride);
        header_offsets.push(off_a);
        header_offsets.push(off_b);
    }
    for off in header_offsets {
        f.seek(SeekFrom::Start(off))
            .map_err(|e| format!("seek slot header {off} failed: {e}"))?;
        f.write_all(&zero_hdr)
            .map_err(|e| format!("zero slot header {off} failed: {e}"))?;
    }
    f.sync_all()
        .map_err(|e| format!("sync raw vault device failed: {e}"))?;
    Ok(())
}

fn read_half_frame(
    f: &mut File,
    offset: u64,
    expected_domain: VaultDomain,
    stride: u64,
) -> Result<(u64, Vec<u8>), String> {
    let max_payload = slot_max_payload_for_stride(stride);
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek {offset} failed: {e}"))?;
    let mut hdr = [0u8; SLOT_HEADER_BYTES];
    f.read_exact(&mut hdr)
        .map_err(|e| format!("read slot header at {offset} failed: {e}"))?;
    if &hdr[0..8] != RAW_SLOT_MAGIC {
        return Err("empty or invalid slot magic".to_string());
    }
    if hdr[8] != expected_domain.tag_byte() {
        return Err(format!(
            "slot domain mismatch: got {}, expected {}",
            hdr[8],
            expected_domain.tag_byte()
        ));
    }
    let seq = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    if seq == 0 || seq == u64::MAX {
        return Err(format!("invalid slot sequence number {seq}"));
    }
    let payload_len = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as usize;
    if payload_len == 0 || payload_len > max_payload {
        return Err(format!("invalid slot payload length {payload_len}"));
    }
    let mut payload = vec![0u8; payload_len];
    f.read_exact(&mut payload)
        .map_err(|e| format!("read slot payload failed: {e}"))?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(&hdr[0..32]);
    hasher.update(&payload);
    let digest = hasher.finalize();
    if !bool::from(hdr[32..64].ct_eq(digest.as_bytes())) {
        return Err("slot frame BLAKE3 checksum mismatch".to_string());
    }
    Ok((seq, payload))
}

fn write_half_frame(
    f: &mut File,
    offset: u64,
    domain: VaultDomain,
    seq: u64,
    payload: &[u8],
    stride: u64,
) -> Result<(), String> {
    let max_payload = slot_max_payload_for_stride(stride);
    if payload.is_empty() || payload.len() > max_payload {
        return Err(format!(
            "raw slot payload ({} bytes) out of range (1..={max_payload})",
            payload.len()
        ));
    }
    let mut hdr = [0u8; SLOT_HEADER_BYTES];
    hdr[0..8].copy_from_slice(RAW_SLOT_MAGIC);
    hdr[8] = domain.tag_byte();
    hdr[16..24].copy_from_slice(&seq.to_le_bytes());
    hdr[24..28].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher.update(&hdr[0..32]);
    hasher.update(payload);
    let digest = hasher.finalize();
    hdr[32..64].copy_from_slice(digest.as_bytes());

    // Write payload first, sync, then write header so a crash mid-payload never
    // leaves a valid header pointing at partial bytes.
    f.seek(SeekFrom::Start(offset + SLOT_HEADER_BYTES as u64))
        .map_err(|e| format!("seek payload {offset} failed: {e}"))?;
    f.write_all(payload)
        .map_err(|e| format!("write payload failed: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync payload failed: {e}"))?;

    f.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek header {offset} failed: {e}"))?;
    f.write_all(&hdr)
        .map_err(|e| format!("write header failed: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync header failed: {e}"))?;
    Ok(())
}

#[cfg(test)]
fn next_slot_target_and_seq(
    f: &mut File,
    domain: VaultDomain,
    stride: u64,
) -> Result<(u64, u64), String> {
    let (off_a, off_b) = slot_offsets_for_stride(domain, stride);
    let seq_a = read_half_frame(f, off_a, domain, stride)
        .ok()
        .map(|(s, _)| s);
    let seq_b = read_half_frame(f, off_b, domain, stride)
        .ok()
        .map(|(s, _)| s);

    let (target_off, next_seq) = match (seq_a, seq_b) {
        (None, None) => (off_a, 1u64),
        (Some(a), None) => (
            off_b,
            a.checked_add(1).ok_or("raw vault sequence overflow")?,
        ),
        (None, Some(b)) => (
            off_a,
            b.checked_add(1).ok_or("raw vault sequence overflow")?,
        ),
        (Some(a), Some(b)) if a >= b => (
            off_b,
            a.checked_add(1).ok_or("raw vault sequence overflow")?,
        ),
        (Some(_), Some(b)) => (
            off_a,
            b.checked_add(1).ok_or("raw vault sequence overflow")?,
        ),
    };
    if next_seq == u64::MAX {
        return Err("raw vault sequence reached saturation limit".to_string());
    }
    Ok((target_off, next_seq))
}

/// Selects the inactive A/B half-slot and next sequence number using only
/// AEAD-authenticated frames so a hostile hypervisor cannot DoS `raw-seal`
/// (with `seq = u64::MAX - 1`) or force overwriting the only valid half-slot
/// by planting a forged unkeyed BLAKE3 frame in the inactive slot.
///
/// When neither half-slot authenticates under the current hardware key (for
/// example right after a measured UKI upgrade where both halves still hold
/// higher-sequence frames from the previous measurement), returns
/// `clear_other_off = Some(off_b)` so the caller zeroes the stale inactive
/// header after `off_a` (`seq = 1`) is written and synced.
fn next_slot_target_and_seq_authenticated(
    f: &mut File,
    domain: VaultDomain,
    hw: &HardwareSealingKey,
    binding_mode: u8,
    stride: u64,
) -> Result<(u64, u64, Option<u64>), String> {
    let (off_a, off_b) = slot_offsets_for_stride(domain, stride);
    let auth_seq = |file: &mut File, off: u64| -> Option<u64> {
        let (seq, bytes) = read_half_frame(file, off, domain, stride).ok()?;
        decrypt_payload_with_key_domain_seq_and_binding(
            &bytes,
            hw,
            domain,
            Some(seq),
            false,
            binding_mode,
        )
        .ok()?;
        Some(seq)
    };
    let seq_a = auth_seq(f, off_a);
    let seq_b = auth_seq(f, off_b);

    let (target_off, next_seq, clear_other_off) = match (seq_a, seq_b) {
        (None, None) => (off_a, 1u64, Some(off_b)),
        (Some(a), None) => (
            off_b,
            a.checked_add(1).ok_or("raw vault sequence overflow")?,
            None,
        ),
        (None, Some(b)) => (
            off_a,
            b.checked_add(1).ok_or("raw vault sequence overflow")?,
            None,
        ),
        (Some(a), Some(b)) if a >= b => (
            off_b,
            a.checked_add(1).ok_or("raw vault sequence overflow")?,
            None,
        ),
        (Some(_), Some(b)) => (
            off_a,
            b.checked_add(1).ok_or("raw vault sequence overflow")?,
            None,
        ),
    };
    if next_seq == u64::MAX {
        return Err("raw vault sequence reached saturation limit".to_string());
    }
    Ok((target_off, next_seq, clear_other_off))
}

fn zero_half_slot_header(f: &mut File, offset: u64) -> Result<(), String> {
    let zero_hdr = [0u8; SLOT_HEADER_BYTES];
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek stale slot header {offset} failed: {e}"))?;
    f.write_all(&zero_hdr)
        .map_err(|e| format!("zero stale slot header {offset} failed: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync zeroed slot header {offset} failed: {e}"))?;
    Ok(())
}

/// Atomically writes sealed vault bytes into the inactive A/B half-slot for
/// `domain`, advancing the monotonic sequence counter by 1.
#[cfg(test)]
pub fn write_raw_vault_bytes(
    device: &Path,
    domain: VaultDomain,
    vault_bytes: &[u8],
) -> Result<u64, String> {
    let stride = probe_raw_store_stride(device)?;
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(device)
        .map_err(|e| format!("failed opening {} rw: {e}", device.display()))?;

    let (target_off, next_seq) = next_slot_target_and_seq(&mut f, domain, stride)?;
    write_half_frame(&mut f, target_off, domain, next_seq, vault_bytes, stride)?;
    Ok(next_seq)
}

/// Returns candidate `(seq, vault_bytes)` frames sorted highest-sequence first.
pub fn read_raw_vault_candidates(
    device: &Path,
    domain: VaultDomain,
) -> Result<Vec<(u64, Vec<u8>)>, String> {
    let stride = probe_raw_store_stride(device)?;
    let (off_a, off_b) = slot_offsets_for_stride(domain, stride);
    let mut f =
        File::open(device).map_err(|e| format!("failed opening {} ro: {e}", device.display()))?;

    let mut candidates = Vec::new();
    if let Ok(frame_a) = read_half_frame(&mut f, off_a, domain, stride) {
        candidates.push(frame_a);
    }
    if let Ok(frame_b) = read_half_frame(&mut f, off_b, domain, stride) {
        candidates.push(frame_b);
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    if candidates.is_empty() {
        return Err(format!(
            "no valid raw vault frame found for domain '{}' on {}",
            domain.as_str(),
            device.display()
        ));
    }
    Ok(candidates)
}

pub fn seal_directory_to_raw_store(
    src_dir: &Path,
    device: &Path,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
) -> Result<(usize, u64), String> {
    seal_directory_to_raw_store_with_binding(
        src_dir,
        device,
        hw,
        domain,
        BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
    )
}

pub fn seal_directory_to_raw_store_with_binding(
    src_dir: &Path,
    device: &Path,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
    binding_mode: u8,
) -> Result<(usize, u64), String> {
    let stride = probe_raw_store_stride(device)?;
    let payload = collect_allowlisted_files(src_dir)?;
    let count = payload.files.len();

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(device)
        .map_err(|e| format!("failed opening {} rw: {e}", device.display()))?;
    let (target_off, seq, clear_other_off) =
        next_slot_target_and_seq_authenticated(&mut f, domain, hw, binding_mode, stride)?;

    // Bind `seq` directly into the SEV-SNP hardware-keyed ELKUKI01 AEAD AAD and
    // authenticated payload so a hostile hypervisor cannot bypass `--min-seq` by
    // copying an older ELKUKI01 ciphertext into an ELKSLT01 frame with a forged
    // higher outer sequence number and recomputed unkeyed BLAKE3 checksum.
    let sealed_bytes = encrypt_payload_with_key_domain_seq_and_binding(
        &payload,
        hw,
        domain,
        Some(seq),
        binding_mode,
    )?;
    write_half_frame(&mut f, target_off, domain, seq, &sealed_bytes, stride)?;
    if let Some(stale_off) = clear_other_off {
        zero_half_slot_header(&mut f, stale_off)?;
    }
    drop(f);

    // Read-back verification.
    let candidates = read_raw_vault_candidates(device, domain)?;
    let (read_seq, read_bytes) = &candidates[0];
    if *read_seq != seq {
        return Err(format!(
            "raw store verification seq mismatch: wrote {seq}, read {read_seq}"
        ));
    }
    let verified = decrypt_payload_with_key_domain_seq_and_binding(
        read_bytes,
        hw,
        domain,
        Some(seq),
        true,
        binding_mode,
    )?;
    if verified.files.len() != count {
        return Err(format!(
            "raw store verification file count mismatch: sealed {count}, read {}",
            verified.files.len()
        ));
    }
    Ok((count, seq))
}

pub fn peek_raw_store_binding_mode(device: &Path, domain: VaultDomain) -> Result<u8, String> {
    let candidates = read_raw_vault_candidates(device, domain)?;
    peek_vault_binding_mode(&candidates[0].1)
}

pub fn unseal_from_raw_store(
    device: &Path,
    dest_dir: &Path,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
) -> Result<(usize, u64), String> {
    unseal_from_raw_store_with_min_seq(device, dest_dir, hw, domain, None)
}

pub fn unseal_from_raw_store_with_min_seq(
    device: &Path,
    dest_dir: &Path,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
    min_seq: Option<u64>,
) -> Result<(usize, u64), String> {
    unseal_from_raw_store_with_min_seq_and_binding(
        device,
        dest_dir,
        hw,
        domain,
        min_seq,
        BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
    )
}

pub fn unseal_from_raw_store_with_min_seq_and_binding(
    device: &Path,
    dest_dir: &Path,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
    min_seq: Option<u64>,
    expected_binding_mode: u8,
) -> Result<(usize, u64), String> {
    let candidates = read_raw_vault_candidates(device, domain)?;
    // `read_raw_vault_candidates` already rejected torn/corrupt half-slots via
    // BLAKE3 and sorted intact frames highest-sequence first. Only decrypt the
    // highest intact sequence frame: falling back to an older intact frame when
    // the newest intact frame fails AEAD would permit an active half-slot
    // downgrade attack by a hostile host that crafts a bogus higher-seq frame
    // or tampers with the latest ciphertext while updating its BLAKE3 header.
    let (seq, bytes) = &candidates[0];
    if let Some(floor) = min_seq
        && *seq < floor
    {
        return Err(format!(
            "raw vault rollback detected for domain '{}': latest intact slot seq={seq} is below required minimum seq={floor}",
            domain.as_str()
        ));
    }
    let count = unseal_bytes_to_directory_with_key_domain_seq_and_binding(
        bytes,
        dest_dir,
        hw,
        domain,
        Some(*seq),
        min_seq.is_some(),
        expected_binding_mode,
    )
    .map_err(|err| {
        format!(
            "failed to unseal latest intact raw vault slot (seq={seq}) for domain '{}': {err}",
            domain.as_str()
        )
    })?;
    Ok((count, *seq))
}

pub fn write_seq_file(path: &Path, seq: u64) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write sequence file through symlink: {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating parent dir {}: {e}", parent.display()))?;
    }
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("getrandom failed: {e}"))?;
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        data_encoding::HEXLOWER.encode(&rand_bytes)
    ));
    let content = format!("{seq}\n");
    {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o644);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("failed creating {}: {e}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed syncing {}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        format!(
            "failed renaming {} -> {}: {e}",
            tmp.display(),
            path.display()
        )
    })?;
    Ok(())
}

pub fn is_valid_raw_node_id(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn write_raw_meta(device: &Path, meta: &RawNodeMeta) -> Result<(), String> {
    probe_raw_store(device)?;
    if let Some(ref nid) = meta.node_id
        && !is_valid_raw_node_id(nid)
    {
        return Err(format!("invalid raw meta node_id: {nid:?}"));
    }
    let body = serde_json::to_vec(meta).map_err(|e| format!("encode raw meta failed: {e}"))?;
    if body.len() > META_MAX_BYTES {
        return Err(format!(
            "raw meta ({} bytes) exceeds max ({META_MAX_BYTES})",
            body.len()
        ));
    }
    let mut hdr = [0u8; SLOT_HEADER_BYTES];
    hdr[0..8].copy_from_slice(RAW_META_MAGIC);
    hdr[24..28].copy_from_slice(&(body.len() as u32).to_le_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher.update(&hdr[0..32]);
    hasher.update(&body);
    hdr[32..64].copy_from_slice(hasher.finalize().as_bytes());

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(device)
        .map_err(|e| format!("open {} rw failed: {e}", device.display()))?;
    f.seek(SeekFrom::Start(META_OFFSET + SLOT_HEADER_BYTES as u64))
        .map_err(|e| format!("seek meta payload failed: {e}"))?;
    f.write_all(&body)
        .map_err(|e| format!("write meta payload failed: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync meta payload failed: {e}"))?;

    f.seek(SeekFrom::Start(META_OFFSET))
        .map_err(|e| format!("seek meta header failed: {e}"))?;
    f.write_all(&hdr)
        .map_err(|e| format!("write meta header failed: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync meta header failed: {e}"))?;
    Ok(())
}

pub fn read_raw_meta(device: &Path) -> Result<RawNodeMeta, String> {
    probe_raw_store(device)?;
    let mut f =
        File::open(device).map_err(|e| format!("open {} ro failed: {e}", device.display()))?;
    f.seek(SeekFrom::Start(META_OFFSET))
        .map_err(|e| format!("seek meta header failed: {e}"))?;
    let mut hdr = [0u8; SLOT_HEADER_BYTES];
    f.read_exact(&mut hdr)
        .map_err(|e| format!("read meta header failed: {e}"))?;
    if &hdr[0..8] != RAW_META_MAGIC {
        return Ok(RawNodeMeta::default());
    }
    let len = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as usize;
    if len == 0 || len > META_MAX_BYTES {
        return Err(format!("invalid raw meta length {len}"));
    }
    let mut body = vec![0u8; len];
    f.read_exact(&mut body)
        .map_err(|e| format!("read meta body failed: {e}"))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&hdr[0..32]);
    hasher.update(&body);
    if !bool::from(hdr[32..64].ct_eq(hasher.finalize().as_bytes())) {
        return Err("raw meta BLAKE3 integrity check failed".to_string());
    }
    let meta: RawNodeMeta =
        serde_json::from_slice(&body).map_err(|e| format!("decode raw meta failed: {e}"))?;
    if let Some(ref nid) = meta.node_id
        && !is_valid_raw_node_id(nid)
    {
        return Err("raw meta contains invalid node_id".to_string());
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use zeroize::Zeroizing;

    fn test_hw(seed: u8) -> HardwareSealingKey {
        HardwareSealingKey {
            key: Zeroizing::new([seed; 32]),
            measurement: [seed.wrapping_add(1); 48],
        }
    }

    fn make_raw_backing_file(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "uki-seal-raw-test-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let img = dir.join("raw-vault.img");
        let f = File::create(&img).unwrap();
        f.set_len(MIN_DEVICE_BYTES + 1024 * 1024).unwrap();
        img
    }

    #[test]
    fn raw_store_ab_roundtrip_and_corruption_fallback() {
        let img = make_raw_backing_file("ab");
        let root = img.parent().unwrap();
        assert!(probe_raw_store(&img).is_err());

        init_raw_store(&img, false).unwrap();
        probe_raw_store(&img).unwrap();
        // Refuses accidental re-init without --force.
        assert!(init_raw_store(&img, false).is_err());

        let hw = test_hw(0x42);
        let src1 = root.join("src1");
        fs::create_dir_all(src1.join("etc/elektrine-edge")).unwrap();
        fs::write(src1.join("etc/elektrine-edge/env"), b"EDGE_SITE_TOKEN=v1\n").unwrap();

        let (cnt1, seq1) =
            seal_directory_to_raw_store(&src1, &img, &hw, VaultDomain::Secrets).unwrap();
        assert_eq!(cnt1, 1);
        assert_eq!(seq1, 1);

        let src2 = root.join("src2");
        fs::create_dir_all(src2.join("etc/elektrine-edge")).unwrap();
        fs::write(src2.join("etc/elektrine-edge/env"), b"EDGE_SITE_TOKEN=v2\n").unwrap();

        let (cnt2, seq2) =
            seal_directory_to_raw_store(&src2, &img, &hw, VaultDomain::Secrets).unwrap();
        assert_eq!(cnt2, 1);
        assert_eq!(seq2, 2);

        let out_latest = root.join("out_latest");
        let (_, read_seq) =
            unseal_from_raw_store(&img, &out_latest, &hw, VaultDomain::Secrets).unwrap();
        assert_eq!(read_seq, 2);
        assert_eq!(
            fs::read_to_string(out_latest.join("etc/elektrine-edge/env")).unwrap(),
            "EDGE_SITE_TOKEN=v2\n"
        );

        // Corrupt Half B (seq=2); reader must cleanly fall back to Half A (seq=1).
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&img)
            .unwrap();
        let (_, off_b) = slot_offsets_for_stride(VaultDomain::Secrets, SLOT_HALF_BYTES);
        f.seek(SeekFrom::Start(off_b + SLOT_HEADER_BYTES as u64 + 8))
            .unwrap();
        f.write_all(&[0xFF, 0xFF, 0xFF, 0xFF]).unwrap();
        f.sync_all().unwrap();

        let out_fallback = root.join("out_fallback");
        let (_, fb_seq) =
            unseal_from_raw_store(&img, &out_fallback, &hw, VaultDomain::Secrets).unwrap();
        assert_eq!(fb_seq, 1);
        assert_eq!(
            fs::read_to_string(out_fallback.join("etc/elektrine-edge/env")).unwrap(),
            "EDGE_SITE_TOKEN=v1\n"
        );

        // Active tampering of the newest slot (forging a valid BLAKE3 frame header
        // over tampered AEAD ciphertext) MUST fail closed rather than silently
        // downgrading to the older Half A (seq=1) slot.
        let mut tampered_vault = read_raw_vault_candidates(&img, VaultDomain::Secrets).unwrap()[0]
            .1
            .clone();
        let last_idx = tampered_vault.len() - 1;
        tampered_vault[last_idx] ^= 0xAA;
        let seq_tampered =
            write_raw_vault_bytes(&img, VaultDomain::Secrets, &tampered_vault).unwrap();
        assert!(seq_tampered >= 2);
        let tamper_err =
            unseal_from_raw_store(&img, &root.join("out_tampered"), &hw, VaultDomain::Secrets)
                .expect_err(
                    "intact higher-seq tampered AEAD slot must fail closed without downgrade",
                );
        assert!(
            tamper_err.contains("latest intact raw vault slot"),
            "{tamper_err}"
        );

        // Cross-domain isolation: kt-witness-state slot is empty.
        assert!(
            unseal_from_raw_store(&img, &root.join("out_kt"), &hw, VaultDomain::KtWitnessState)
                .is_err()
        );

        // Wrong measurement fails closed.
        let wrong_hw = test_hw(0x99);
        assert!(
            unseal_from_raw_store(
                &img,
                &root.join("out_wrong"),
                &wrong_hw,
                VaultDomain::Secrets
            )
            .is_err()
        );

        // NodeAppsState domain round-trips in its own isolated A/B slot.
        let app_src = root.join("app_src");
        fs::create_dir_all(app_src.join("var/lib/elektrine-node-apps/arblarg")).unwrap();
        fs::write(
            app_src.join("var/lib/elektrine-node-apps/arblarg/state.json"),
            b"{\"retention\":\"sealed_nvme\"}",
        )
        .unwrap();
        let (app_cnt, app_seq) =
            seal_directory_to_raw_store(&app_src, &img, &hw, VaultDomain::NodeAppsState).unwrap();
        assert_eq!(app_cnt, 1);

        // MtaState domain round-trips Bayes/enclave MX TLS + runtime DKIM in its own A/B slot.
        let mta_src = root.join("mta_src");
        fs::create_dir_all(mta_src.join("run/elektrine/mta-state")).unwrap();
        fs::create_dir_all(mta_src.join("var/lib/elektrine/dkim")).unwrap();
        fs::write(
            mta_src.join("run/elektrine/mta-state/bayes.enc"),
            b"sealed-bayes",
        )
        .unwrap();
        fs::write(
            mta_src.join("run/elektrine/mta-state/mx-tls.enc"),
            b"sealed-mxtls",
        )
        .unwrap();
        fs::write(
            mta_src.join("var/lib/elektrine/dkim/example.com.default.key"),
            b"dkim-key",
        )
        .unwrap();
        let (mta_cnt, mta_seq) =
            seal_directory_to_raw_store(&mta_src, &img, &hw, VaultDomain::MtaState).unwrap();
        assert_eq!(mta_cnt, 3);
        assert_eq!(mta_seq, 1);
        let mta_out = root.join("mta_out");
        let (unsealed_mta_cnt, unsealed_mta_seq) =
            unseal_from_raw_store(&img, &mta_out, &hw, VaultDomain::MtaState).unwrap();
        assert_eq!(unsealed_mta_cnt, 3);
        assert_eq!(unsealed_mta_seq, 1);
        assert_eq!(
            fs::read(mta_out.join("run/elektrine/mta-state/bayes.enc")).unwrap(),
            b"sealed-bayes"
        );
        assert_eq!(
            fs::read(mta_out.join("var/lib/elektrine/dkim/example.com.default.key")).unwrap(),
            b"dkim-key"
        );

        // MonarchState domain round-trips anti-rollback state in its own isolated A/B slot.
        let monarch_src = root.join("monarch_src");
        fs::create_dir_all(monarch_src.join("var/lib/elektrine-monarch")).unwrap();
        fs::write(
            monarch_src.join("var/lib/elektrine-monarch/kt-state.json"),
            b"{\"tree_size\":42}",
        )
        .unwrap();
        let (monarch_cnt, monarch_seq) =
            seal_directory_to_raw_store(&monarch_src, &img, &hw, VaultDomain::MonarchState)
                .unwrap();
        assert_eq!((monarch_cnt, monarch_seq), (1, 1));
        let monarch_out = root.join("monarch_out");
        let (unsealed_monarch_cnt, unsealed_monarch_seq) =
            unseal_from_raw_store(&img, &monarch_out, &hw, VaultDomain::MonarchState).unwrap();
        assert_eq!((unsealed_monarch_cnt, unsealed_monarch_seq), (1, 1));
        assert_eq!(
            fs::read(monarch_out.join("var/lib/elektrine-monarch/kt-state.json")).unwrap(),
            b"{\"tree_size\":42}"
        );
        assert_eq!(app_seq, 1);
        let app_out = root.join("app_out");
        let (_, app_read_seq) =
            unseal_from_raw_store(&img, &app_out, &hw, VaultDomain::NodeAppsState).unwrap();
        assert_eq!(app_read_seq, 1);
        assert_eq!(
            fs::read_to_string(app_out.join("var/lib/elektrine-node-apps/arblarg/state.json"))
                .unwrap(),
            "{\"retention\":\"sealed_nvme\"}"
        );
        // Cross-domain isolation: NodeAppsState cannot unseal Secrets.
        assert!(
            unseal_from_raw_store(&img, &root.join("out_cross"), &hw, VaultDomain::CaddyCache)
                .is_err()
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn raw_store_min_seq_blocks_full_disk_rollback_and_writes_seq_file() {
        let img = make_raw_backing_file("min-seq");
        let root = img.parent().unwrap();
        init_raw_store(&img, false).unwrap();

        let hw = test_hw(0x55);
        let src1 = root.join("src1");
        fs::create_dir_all(src1.join("var/lib/elektrine-node-apps/arblarg")).unwrap();
        fs::write(
            src1.join("var/lib/elektrine-node-apps/arblarg/state.json"),
            b"{\"epoch\":1}",
        )
        .unwrap();
        let (_, seq1) =
            seal_directory_to_raw_store(&src1, &img, &hw, VaultDomain::NodeAppsState).unwrap();
        assert_eq!(seq1, 1);

        // Snapshot entire disk image at T1 (simulating a hostile hypervisor snapshot).
        let snap_t1 = root.join("raw-vault-t1.img");
        fs::copy(&img, &snap_t1).unwrap();

        // Advance vault to T2 (seq=2).
        let src2 = root.join("src2");
        fs::create_dir_all(src2.join("var/lib/elektrine-node-apps/arblarg")).unwrap();
        fs::write(
            src2.join("var/lib/elektrine-node-apps/arblarg/state.json"),
            b"{\"epoch\":2}",
        )
        .unwrap();
        let (_, seq2) =
            seal_directory_to_raw_store(&src2, &img, &hw, VaultDomain::NodeAppsState).unwrap();
        assert_eq!(seq2, 2);

        // With min_seq=2, latest image unseals cleanly.
        let out_ok = root.join("out_ok");
        let (_, read_seq) = unseal_from_raw_store_with_min_seq(
            &img,
            &out_ok,
            &hw,
            VaultDomain::NodeAppsState,
            Some(2),
        )
        .unwrap();
        assert_eq!(read_seq, 2);

        // Host rolls whole disk back to T1 snapshot (seq=1); min_seq=2 rejects it without writing dest_dir.
        let out_rb = root.join("out_rollback");
        let err = unseal_from_raw_store_with_min_seq(
            &snap_t1,
            &out_rb,
            &hw,
            VaultDomain::NodeAppsState,
            Some(2),
        )
        .expect_err("rolled-back disk snapshot must fail closed when seq < min_seq");
        assert!(err.contains("rollback detected"), "{err}");
        assert!(!out_rb.exists(), "dest_dir must not be written on rollback");

        // Host replays T1's genuine ELKUKI01 ciphertext (sealed at seq=1) into a
        // forged ELKSLT01 frame with outer seq=2 and a recomputed unkeyed BLAKE3
        // checksum. AEAD AAD + authenticated payload raw_seq MUST reject it!
        let t1_candidates =
            read_raw_vault_candidates(&snap_t1, VaultDomain::NodeAppsState).unwrap();
        assert_eq!(t1_candidates[0].0, 1);
        let forged_img = root.join("raw-vault-forged-seq.img");
        fs::copy(&snap_t1, &forged_img).unwrap();
        let (off_a, off_b) = slot_offsets_for_stride(VaultDomain::NodeAppsState, SLOT_HALF_BYTES);
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&forged_img)
                .unwrap();
            // Zero Half A and write T1's ciphertext into Half B with forged seq=2.
            f.seek(SeekFrom::Start(off_a)).unwrap();
            f.write_all(&[0u8; SLOT_HEADER_BYTES]).unwrap();
            write_half_frame(
                &mut f,
                off_b,
                VaultDomain::NodeAppsState,
                2,
                &t1_candidates[0].1,
                SLOT_HALF_BYTES,
            )
            .unwrap();
        }
        let out_forged = root.join("out_forged");
        let forged_err = unseal_from_raw_store_with_min_seq(
            &forged_img,
            &out_forged,
            &hw,
            VaultDomain::NodeAppsState,
            Some(2),
        )
        .expect_err("forged outer seq over rolled-back ELKUKI01 ciphertext must fail AEAD");
        assert!(
            forged_err.contains("forged raw slot sequence")
                || forged_err.contains("AEAD decryption failed"),
            "{forged_err}"
        );
        assert!(!out_forged.exists());
        // Even without --min-seq, mismatched outer seq vs AEAD-authenticated seq must fail.
        assert!(
            unseal_from_raw_store(&forged_img, &out_forged, &hw, VaultDomain::NodeAppsState)
                .is_err()
        );

        // Legacy unflagged ELKUKI01 blob (header[11] == 0) must be rejected when --min-seq is enforced.
        let legacy_img = root.join("raw-vault-legacy.img");
        fs::copy(&snap_t1, &legacy_img).unwrap();
        init_raw_store(&legacy_img, true).unwrap();
        let legacy_payload = collect_allowlisted_files(&src1).unwrap();
        let legacy_blob = crate::vault::encrypt_payload_with_key_and_domain(
            &legacy_payload,
            &hw,
            VaultDomain::NodeAppsState,
        )
        .unwrap();
        write_raw_vault_bytes(&legacy_img, VaultDomain::NodeAppsState, &legacy_blob).unwrap();
        let legacy_err = unseal_from_raw_store_with_min_seq(
            &legacy_img,
            &root.join("out_legacy_min"),
            &hw,
            VaultDomain::NodeAppsState,
            Some(1),
        )
        .expect_err("unflagged legacy vault must fail closed when --min-seq is enforced");
        assert!(
            legacy_err.contains("sequence-authenticated"),
            "{legacy_err}"
        );
        // Without --min-seq, legacy vault remains readable for upgrade compatibility.
        assert!(
            unseal_from_raw_store(
                &legacy_img,
                &root.join("out_legacy_compat"),
                &hw,
                VaultDomain::NodeAppsState,
            )
            .is_ok()
        );

        // write_seq_file writes cleanly and rejects symlinks.
        let seq_path = root.join("run/node-apps-state.seq");
        write_seq_file(&seq_path, seq2).unwrap();
        assert_eq!(fs::read_to_string(&seq_path).unwrap(), "2\n");

        #[cfg(unix)]
        {
            let link = root.join("run/symlink.seq");
            std::os::unix::fs::symlink(&seq_path, &link).unwrap();
            assert!(write_seq_file(&link, 9).is_err());
        }

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn raw_meta_roundtrip_and_tamper_rejection() {
        let img = make_raw_backing_file("meta");
        let root = img.parent().unwrap();
        init_raw_store(&img, false).unwrap();
        assert_eq!(read_raw_meta(&img).unwrap(), RawNodeMeta::default());

        let meta = RawNodeMeta {
            node_id: Some("nl-edge-01".to_string()),
            network_units: vec![RawNetworkUnit {
                filename: "10-elektrine-disk-eth0.network".to_string(),
                content: "[Match]\nName=eth0\n[Network]\nDHCP=yes\n".to_string(),
            }],
        };
        write_raw_meta(&img, &meta).unwrap();
        assert_eq!(read_raw_meta(&img).unwrap(), meta);

        // Tamper one byte in meta payload -> BLAKE3 rejects.
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&img)
            .unwrap();
        f.seek(SeekFrom::Start(META_OFFSET + SLOT_HEADER_BYTES as u64 + 2))
            .unwrap();
        f.write_all(b"X").unwrap();
        assert!(read_raw_meta(&img).is_err());

        // Invalid node_id is rejected on write.
        let bad_meta = RawNodeMeta {
            node_id: Some("bad\nnode_id".to_string()),
            network_units: vec![],
        };
        assert!(write_raw_meta(&img, &bad_meta).is_err());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn raw_store_caddy_cache_upgrade_wrap_roundtrip_across_uki_measurements() {
        use crate::vault::{
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP, derive_wrapped_hardware_sealing_key,
        };

        let img = make_raw_backing_file("caddy-upgrade-wrap");
        let root = img.parent().unwrap();
        init_raw_store(&img, false).unwrap();

        let src = root.join("src");
        fs::create_dir_all(src.join("run/caddy/certificates/acme")).unwrap();
        fs::write(
            src.join("run/caddy/certificates/acme/elektrine.com.crt"),
            b"LEAF-CERT",
        )
        .unwrap();

        let chip_old = HardwareSealingKey {
            key: zeroize::Zeroizing::new([0x55u8; 32]),
            measurement: [0x11u8; 48],
        };
        let chip_new = HardwareSealingKey {
            key: zeroize::Zeroizing::new([0x55u8; 32]),
            measurement: [0x22u8; 48],
        };
        let wrap_secret = b"ess_host_secret_0123456789abcdef";
        let wrapped_old = derive_wrapped_hardware_sealing_key(&chip_old, wrap_secret).unwrap();
        let wrapped_new = derive_wrapped_hardware_sealing_key(&chip_new, wrap_secret).unwrap();

        let (count, seq) = seal_directory_to_raw_store_with_binding(
            &src,
            &img,
            &wrapped_old,
            VaultDomain::CaddyCache,
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(seq, 1);
        assert_eq!(
            peek_raw_store_binding_mode(&img, VaultDomain::CaddyCache).unwrap(),
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP
        );

        let dest = root.join("dest_new_uki");
        let (unsealed_count, unsealed_seq) = unseal_from_raw_store_with_min_seq_and_binding(
            &img,
            &dest,
            &wrapped_new,
            VaultDomain::CaddyCache,
            None,
            BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        assert_eq!(unsealed_count, 1);
        assert_eq!(unsealed_seq, 1);
        assert_eq!(
            fs::read(dest.join("run/caddy/certificates/acme/elektrine.com.crt")).unwrap(),
            b"LEAF-CERT"
        );

        // Measurement-bound unseal against the BINDING=2 slot must fail closed.
        assert!(
            unseal_from_raw_store(
                &img,
                &root.join("dest_wrong_mode"),
                &wrapped_new,
                VaultDomain::CaddyCache
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn forged_inactive_half_slot_cannot_dos_or_overwrite_active_slot() {
        let img = make_raw_backing_file("forged-inactive-slot");
        let root = img.parent().unwrap();
        init_raw_store(&img, false).unwrap();

        let src = root.join("src");
        fs::create_dir_all(src.join("opt/elektrine-mta")).unwrap();
        fs::write(src.join("opt/elektrine-mta/mta.env"), b"MTA_MODE=active\n").unwrap();

        let hw = HardwareSealingKey {
            key: zeroize::Zeroizing::new([0x33u8; 32]),
            measurement: [0x44u8; 48],
        };

        // Seal seq=1 into half A.
        let (_, seq1) = seal_directory_to_raw_store(&src, &img, &hw, VaultDomain::Secrets).unwrap();
        assert_eq!(seq1, 1);

        // Hostile hypervisor plants a forged unkeyed frame with seq = u64::MAX - 1 in half B.
        let (_, off_b) = slot_offsets_for_stride(VaultDomain::Secrets, SLOT_HALF_BYTES);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&img)
            .unwrap();
        write_half_frame(
            &mut f,
            off_b,
            VaultDomain::Secrets,
            u64::MAX - 1,
            b"FORGED",
            SLOT_HALF_BYTES,
        )
        .unwrap();
        drop(f);

        // Next raw-seal must ignore the unauthenticated half B, overwrite half B with seq=2,
        // and preserve half A intact.
        let (_, seq2) = seal_directory_to_raw_store(&src, &img, &hw, VaultDomain::Secrets).unwrap();
        assert_eq!(seq2, 2);

        let dest = root.join("dest");
        let (count, unsealed_seq) =
            unseal_from_raw_store(&img, &dest, &hw, VaultDomain::Secrets).unwrap();
        assert_eq!(count, 1);
        assert_eq!(unsealed_seq, 2);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn uki_upgrade_clears_stale_higher_seq_inactive_half_slot() {
        let img = make_raw_backing_file("uki-upgrade-stale-half-b");
        let root = img.parent().unwrap();
        init_raw_store(&img, false).unwrap();

        let src = root.join("src");
        fs::create_dir_all(src.join("opt/elektrine-mta")).unwrap();
        fs::write(src.join("opt/elektrine-mta/mta.env"), b"MTA_MODE=v1\n").unwrap();

        let hw_old = HardwareSealingKey {
            key: zeroize::Zeroizing::new([0x11u8; 32]),
            measurement: [0xaa; 48],
        };
        let hw_new = HardwareSealingKey {
            key: zeroize::Zeroizing::new([0x22u8; 32]),
            measurement: [0xbb; 48],
        };

        // Previous UKI measurement populated both A (seq=1) and B (seq=2).
        let (_, s1) =
            seal_directory_to_raw_store(&src, &img, &hw_old, VaultDomain::Secrets).unwrap();
        let (_, s2) =
            seal_directory_to_raw_store(&src, &img, &hw_old, VaultDomain::Secrets).unwrap();
        assert_eq!((s1, s2), (1, 2));

        // Upgraded UKI measurement cannot decrypt either old slot; sealing must succeed with
        // seq=1 in half A, clear the stale seq=2 header in half B, and unseal cleanly on reboot.
        fs::write(src.join("opt/elektrine-mta/mta.env"), b"MTA_MODE=v2\n").unwrap();
        let (count_new, s_new) =
            seal_directory_to_raw_store(&src, &img, &hw_new, VaultDomain::Secrets).unwrap();
        assert_eq!((count_new, s_new), (1, 1));

        let dest = root.join("dest_v2");
        let (unsealed_count, unsealed_seq) =
            unseal_from_raw_store(&img, &dest, &hw_new, VaultDomain::Secrets).unwrap();
        assert_eq!((unsealed_count, unsealed_seq), (1, 1));
        assert_eq!(
            fs::read_to_string(dest.join("opt/elektrine-mta/mta.env")).unwrap(),
            "MTA_MODE=v2\n"
        );

        // Subsequent re-seal under the new measurement advances to seq=2 in half B.
        let (_, s_new2) =
            seal_directory_to_raw_store(&src, &img, &hw_new, VaultDomain::Secrets).unwrap();
        assert_eq!(s_new2, 2);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn large_nvme_backing_uses_16mib_slots_for_multi_megabyte_node_apps_state() {
        let dir = std::env::temp_dir().join(format!(
            "uki-raw-large-stride-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let img = dir.join("disk.raw");
        let f = File::create(&img).unwrap();
        f.set_len(LARGE_MIN_DEVICE_BYTES + 1024 * 1024).unwrap();
        drop(f);

        init_raw_store(&img, false).unwrap();
        assert_eq!(probe_raw_store_stride(&img).unwrap(), LARGE_SLOT_HALF_BYTES);

        let src = dir.join("src");
        fs::create_dir_all(src.join("var/lib/elektrine-node-apps/social-pds")).unwrap();
        // 3.5 MiB raw file base64-encodes to ~4.7 MiB, exceeding legacy 4 MiB slots but fitting 16 MiB slots.
        let big = vec![0x5au8; 3_500_000];
        fs::write(
            src.join("var/lib/elektrine-node-apps/social-pds/state.json"),
            &big,
        )
        .unwrap();

        let hw = HardwareSealingKey {
            key: zeroize::Zeroizing::new([0x77u8; 32]),
            measurement: [0x88u8; 48],
        };
        let (count, seq) = seal_directory_to_raw_store_with_binding(
            &src,
            &img,
            &hw,
            VaultDomain::NodeAppsState,
            crate::vault::BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        assert_eq!((count, seq), (1, 1));

        let dest = dir.join("dest");
        let (ucount, useq) = unseal_from_raw_store_with_min_seq_and_binding(
            &img,
            &dest,
            &hw,
            VaultDomain::NodeAppsState,
            Some(1),
            crate::vault::BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
        )
        .unwrap();
        assert_eq!((ucount, useq), (1, 1));
        assert_eq!(
            fs::read(dest.join("var/lib/elektrine-node-apps/social-pds/state.json"))
                .unwrap()
                .len(),
            big.len()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
