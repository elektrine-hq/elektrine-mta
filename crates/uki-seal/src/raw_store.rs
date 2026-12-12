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
    VaultDomain, collect_allowlisted_files, decrypt_payload_with_key_and_domain,
    encrypt_payload_with_key_and_domain, unseal_bytes_to_directory_with_key_and_domain,
};

pub const RAW_SUPER_MAGIC: &[u8; 8] = b"ELKRAW01";
pub const RAW_SUPER_VERSION: u8 = 1;
pub const RAW_SLOT_MAGIC: &[u8; 8] = b"ELKSLT01";
pub const RAW_META_MAGIC: &[u8; 8] = b"ELKMTA01";

pub const SUPERBLOCK_LEN: usize = 4096;
pub const META_OFFSET: u64 = 4096;
pub const META_MAX_BYTES: usize = 65536 - 64;

pub const SLOT_HALF_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB per half-slot (8 MiB A/B per domain)
pub const SLOT_HEADER_BYTES: usize = 64;
pub const SLOT_MAX_PAYLOAD_BYTES: usize = (SLOT_HALF_BYTES as usize) - SLOT_HEADER_BYTES;

pub const SECRETS_SLOT_OFFSET: u64 = 1024 * 1024; // 1 MiB .. 9 MiB
pub const KT_WITNESS_SLOT_OFFSET: u64 = SECRETS_SLOT_OFFSET + 2 * SLOT_HALF_BYTES; // 9 MiB .. 17 MiB
pub const CADDY_CACHE_SLOT_OFFSET: u64 = KT_WITNESS_SLOT_OFFSET + 2 * SLOT_HALF_BYTES; // 17 MiB .. 25 MiB
pub const MIN_DEVICE_BYTES: u64 = CADDY_CACHE_SLOT_OFFSET + 2 * SLOT_HALF_BYTES; // 25 MiB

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

fn slot_offsets(domain: VaultDomain) -> (u64, u64) {
    let base = match domain {
        VaultDomain::Secrets => SECRETS_SLOT_OFFSET,
        VaultDomain::KtWitnessState => KT_WITNESS_SLOT_OFFSET,
        VaultDomain::CaddyCache => CADDY_CACHE_SLOT_OFFSET,
    };
    (base, base + SLOT_HALF_BYTES)
}

fn build_superblock() -> [u8; SUPERBLOCK_LEN] {
    let mut sb = [0u8; SUPERBLOCK_LEN];
    sb[0..8].copy_from_slice(RAW_SUPER_MAGIC);
    sb[8] = RAW_SUPER_VERSION;
    sb[12..16].copy_from_slice(&(SLOT_HALF_BYTES as u32).to_le_bytes());
    let digest = blake3::hash(&sb[0..32]);
    sb[32..64].copy_from_slice(digest.as_bytes());
    sb
}

fn verify_superblock(sb: &[u8; SUPERBLOCK_LEN]) -> Result<(), String> {
    if &sb[0..8] != RAW_SUPER_MAGIC {
        return Err("device does not carry ELKRAW01 raw vault superblock".to_string());
    }
    if sb[8] != RAW_SUPER_VERSION {
        return Err(format!("unsupported ELKRAW01 version {}", sb[8]));
    }
    let stride = u32::from_le_bytes([sb[12], sb[13], sb[14], sb[15]]) as u64;
    if stride != SLOT_HALF_BYTES {
        return Err(format!(
            "unexpected ELKRAW01 slot stride {stride} (expected {SLOT_HALF_BYTES})"
        ));
    }
    let expected = blake3::hash(&sb[0..32]);
    if !bool::from(sb[32..64].ct_eq(expected.as_bytes())) {
        return Err("ELKRAW01 superblock integrity check failed".to_string());
    }
    Ok(())
}

pub fn probe_raw_store(device: &Path) -> Result<(), String> {
    let mut f = File::open(device)
        .map_err(|e| format!("failed to open raw vault device {}: {e}", device.display()))?;
    let mut sb = [0u8; SUPERBLOCK_LEN];
    f.read_exact(&mut sb)
        .map_err(|e| format!("failed to read superblock from {}: {e}", device.display()))?;
    verify_superblock(&sb)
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

    let sb = build_superblock();
    f.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek superblock failed: {e}"))?;
    f.write_all(&sb)
        .map_err(|e| format!("write superblock failed: {e}"))?;

    // Clear the first 64 bytes of meta and each A/B half-slot header so stale
    // pre-existing garbage cannot look like valid frames.
    let zero_hdr = [0u8; SLOT_HEADER_BYTES];
    for &off in &[
        META_OFFSET,
        SECRETS_SLOT_OFFSET,
        SECRETS_SLOT_OFFSET + SLOT_HALF_BYTES,
        KT_WITNESS_SLOT_OFFSET,
        KT_WITNESS_SLOT_OFFSET + SLOT_HALF_BYTES,
        CADDY_CACHE_SLOT_OFFSET,
        CADDY_CACHE_SLOT_OFFSET + SLOT_HALF_BYTES,
    ] {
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
) -> Result<(u64, Vec<u8>), String> {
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
    if payload_len == 0 || payload_len > SLOT_MAX_PAYLOAD_BYTES {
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
) -> Result<(), String> {
    if payload.is_empty() || payload.len() > SLOT_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "raw slot payload ({} bytes) out of range (1..={SLOT_MAX_PAYLOAD_BYTES})",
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
    f.sync_all().map_err(|e| format!("sync payload failed: {e}"))?;

    f.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek header {offset} failed: {e}"))?;
    f.write_all(&hdr)
        .map_err(|e| format!("write header failed: {e}"))?;
    f.sync_all().map_err(|e| format!("sync header failed: {e}"))?;
    Ok(())
}

/// Atomically writes sealed vault bytes into the inactive A/B half-slot for
/// `domain`, advancing the monotonic sequence counter by 1.
pub fn write_raw_vault_bytes(
    device: &Path,
    domain: VaultDomain,
    vault_bytes: &[u8],
) -> Result<u64, String> {
    probe_raw_store(device)?;
    let (off_a, off_b) = slot_offsets(domain);
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(device)
        .map_err(|e| format!("failed opening {} rw: {e}", device.display()))?;

    let seq_a = read_half_frame(&mut f, off_a, domain).ok().map(|(s, _)| s);
    let seq_b = read_half_frame(&mut f, off_b, domain).ok().map(|(s, _)| s);

    let (target_off, next_seq) = match (seq_a, seq_b) {
        (None, None) => (off_a, 1u64),
        (Some(a), None) => (off_b, a.checked_add(1).ok_or("raw vault sequence overflow")?),
        (None, Some(b)) => (off_a, b.checked_add(1).ok_or("raw vault sequence overflow")?),
        (Some(a), Some(b)) if a >= b => {
            (off_b, a.checked_add(1).ok_or("raw vault sequence overflow")?)
        }
        (Some(_), Some(b)) => (off_a, b.checked_add(1).ok_or("raw vault sequence overflow")?),
    };
    if next_seq == u64::MAX {
        return Err("raw vault sequence reached saturation limit".to_string());
    }

    write_half_frame(&mut f, target_off, domain, next_seq, vault_bytes)?;
    Ok(next_seq)
}

/// Returns candidate `(seq, vault_bytes)` frames sorted highest-sequence first.
pub fn read_raw_vault_candidates(
    device: &Path,
    domain: VaultDomain,
) -> Result<Vec<(u64, Vec<u8>)>, String> {
    probe_raw_store(device)?;
    let (off_a, off_b) = slot_offsets(domain);
    let mut f = File::open(device)
        .map_err(|e| format!("failed opening {} ro: {e}", device.display()))?;

    let mut candidates = Vec::new();
    if let Ok(frame_a) = read_half_frame(&mut f, off_a, domain) {
        candidates.push(frame_a);
    }
    if let Ok(frame_b) = read_half_frame(&mut f, off_b, domain) {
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
    let payload = collect_allowlisted_files(src_dir)?;
    let count = payload.files.len();
    let sealed_bytes = encrypt_payload_with_key_and_domain(&payload, hw, domain)?;
    let seq = write_raw_vault_bytes(device, domain, &sealed_bytes)?;

    // Read-back verification.
    let candidates = read_raw_vault_candidates(device, domain)?;
    let (read_seq, read_bytes) = &candidates[0];
    if *read_seq != seq {
        return Err(format!(
            "raw store verification seq mismatch: wrote {seq}, read {read_seq}"
        ));
    }
    let verified = decrypt_payload_with_key_and_domain(read_bytes, hw, domain)?;
    if verified.files.len() != count {
        return Err(format!(
            "raw store verification file count mismatch: sealed {count}, read {}",
            verified.files.len()
        ));
    }
    Ok((count, seq))
}

pub fn unseal_from_raw_store(
    device: &Path,
    dest_dir: &Path,
    hw: &HardwareSealingKey,
    domain: VaultDomain,
) -> Result<(usize, u64), String> {
    let candidates = read_raw_vault_candidates(device, domain)?;
    // `read_raw_vault_candidates` already rejected torn/corrupt half-slots via
    // BLAKE3 and sorted intact frames highest-sequence first. Only decrypt the
    // highest intact sequence frame: falling back to an older intact frame when
    // the newest intact frame fails AEAD would permit an active half-slot
    // downgrade attack by a hostile host that crafts a bogus higher-seq frame
    // or tampers with the latest ciphertext while updating its BLAKE3 header.
    let (seq, bytes) = &candidates[0];
    let count = unseal_bytes_to_directory_with_key_and_domain(bytes, dest_dir, hw, domain)
        .map_err(|err| {
            format!(
                "failed to unseal latest intact raw vault slot (seq={seq}) for domain '{}': {err}",
                domain.as_str()
            )
        })?;
    Ok((count, *seq))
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
    f.sync_all().map_err(|e| format!("sync meta payload failed: {e}"))?;

    f.seek(SeekFrom::Start(META_OFFSET))
        .map_err(|e| format!("seek meta header failed: {e}"))?;
    f.write_all(&hdr)
        .map_err(|e| format!("write meta header failed: {e}"))?;
    f.sync_all().map_err(|e| format!("sync meta header failed: {e}"))?;
    Ok(())
}

pub fn read_raw_meta(device: &Path) -> Result<RawNodeMeta, String> {
    probe_raw_store(device)?;
    let mut f = File::open(device)
        .map_err(|e| format!("open {} ro failed: {e}", device.display()))?;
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
        let mut f = OpenOptions::new().read(true).write(true).open(&img).unwrap();
        let (_, off_b) = slot_offsets(VaultDomain::Secrets);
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
        let mut tampered_vault = read_raw_vault_candidates(&img, VaultDomain::Secrets).unwrap()[0].1.clone();
        let last_idx = tampered_vault.len() - 1;
        tampered_vault[last_idx] ^= 0xAA;
        let seq_tampered = write_raw_vault_bytes(&img, VaultDomain::Secrets, &tampered_vault).unwrap();
        assert!(seq_tampered >= 2);
        let tamper_err = unseal_from_raw_store(&img, &root.join("out_tampered"), &hw, VaultDomain::Secrets)
            .expect_err("intact higher-seq tampered AEAD slot must fail closed without downgrade");
        assert!(tamper_err.contains("latest intact raw vault slot"), "{tamper_err}");

        // Cross-domain isolation: kt-witness-state slot is empty.
        assert!(
            unseal_from_raw_store(&img, &root.join("out_kt"), &hw, VaultDomain::KtWitnessState)
                .is_err()
        );

        // Wrong measurement fails closed.
        let wrong_hw = test_hw(0x99);
        assert!(
            unseal_from_raw_store(&img, &root.join("out_wrong"), &wrong_hw, VaultDomain::Secrets)
                .is_err()
        );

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
        let mut f = OpenOptions::new().read(true).write(true).open(&img).unwrap();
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
}
