use std::collections::BTreeMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE64;
use ed25519_dalek::{Signer, SigningKey};
use elektrine_core::ohttp::{x25519_public_key_from_secret, OhttpKeyConfig};
use elektrine_core::runtime_invariants::{collect_live_runtime_invariants, RuntimeInvariants};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub const EDGE_ATTEST_VERSION: &str = "edge-ram-attest-v1";
const ZERO_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone)]
pub struct EdgeRuntimeIdentity {
    pub site_name: String,
    pub boot_id: String,
    pub booted_at: String,
    pub kernel_release: String,
    pub binary_sha256: String,
    signing_key_seed: Zeroizing<[u8; 32]>,
    pub public_key_b64: String,
    pub ohttp_key_id: u8,
    ohttp_secret_key: Zeroizing<[u8; 32]>,
    pub ohttp_key_config: OhttpKeyConfig,
    pub ohttp_key_config_list: Vec<u8>,
    pub ech_config_list_b64: Option<String>,
    pub tls_spki_sha256: Option<String>,
    pub sev_snp_report_b64: Option<String>,
    pub ram_only: bool,
    pub readonly_root: bool,
    pub mlockall_active: bool,
    pub rlimit_core_zero: bool,
    pub swap_bytes: u64,
    pub runtime_invariants: RuntimeInvariants,
}

impl EdgeRuntimeIdentity {
    pub fn generate(site_name: &str, ohttp_key_id: u8, ech_config_list_b64: Option<String>) -> Self {
        Self::generate_with_tls_spki(site_name, ohttp_key_id, ech_config_list_b64, None)
    }

    pub fn generate_with_tls_spki(
        site_name: &str,
        ohttp_key_id: u8,
        ech_config_list_b64: Option<String>,
        tls_spki_sha256: Option<String>,
    ) -> Self {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut ohttp_sk = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *ed_seed).expect("OS CSPRNG unavailable for Ed25519 key generation");
        getrandom::fill(&mut *ohttp_sk).expect("OS CSPRNG unavailable for OHTTP key generation");

        let signing_key = SigningKey::from_bytes(&ed_seed);
        let public_key_b64 = BASE64.encode(signing_key.verifying_key().as_bytes());
        let ohttp_pk = x25519_public_key_from_secret(&ohttp_sk);
        let ohttp_key_config = OhttpKeyConfig {
            key_id: ohttp_key_id,
            public_key: ohttp_pk,
        };
        let ohttp_key_config_list = ohttp_key_config.to_key_config_list_bytes();

        let normalized_site = site_name.trim().to_ascii_lowercase();
        let boot_id = uuid::Uuid::new_v4().to_string();
        let booted_at = current_iso8601();
        let kernel_release = read_kernel_release();
        let binary_sha256 = hash_self_exe();
        let normalized_spki = normalize_sha256_hex(tls_spki_sha256.as_deref());

        let ech_sha256 = ech_config_list_b64
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| sha256_hex(s.trim().as_bytes()))
            .unwrap_or_else(|| ZERO_SHA256.to_string());
        let ohttp_sha256 = sha256_hex(&ohttp_key_config_list);

        let report_data = match normalized_spki.as_deref() {
            Some(spki) => expected_report_data_v3(
                &public_key_b64,
                &normalized_site,
                &boot_id,
                &ech_sha256,
                &ohttp_sha256,
                spki,
            ),
            None => expected_report_data_v2(
                &public_key_b64,
                &normalized_site,
                &boot_id,
                &ech_sha256,
                &ohttp_sha256,
            ),
        };
        let sev_snp_report_b64 = read_sev_snp_report(&report_data);

        let (mlockall_active, rlimit_core_zero) = enforce_memory_hardening();
        let swap_bytes = read_swap_bytes();
        let readonly_root = is_root_readonly();
        let runtime_invariants = collect_live_runtime_invariants();
        let ram_only = readonly_root
            && swap_bytes == 0
            && mlockall_active
            && rlimit_core_zero
            && runtime_invariants.zero_writable_block_mounts
            && runtime_invariants.zero_swap;

        Self {
            site_name: normalized_site,
            boot_id,
            booted_at,
            kernel_release,
            binary_sha256,
            signing_key_seed: ed_seed,
            public_key_b64,
            ohttp_key_id,
            ohttp_secret_key: ohttp_sk,
            ohttp_key_config,
            ohttp_key_config_list,
            ech_config_list_b64,
            tls_spki_sha256: normalized_spki,
            sev_snp_report_b64,
            ram_only,
            readonly_root,
            mlockall_active,
            rlimit_core_zero,
            swap_bytes,
            runtime_invariants,
        }
    }

    pub fn with_updated_ech(&self, ech_config_list_b64: Option<String>) -> Self {
        self.with_updated_bindings(ech_config_list_b64, self.tls_spki_sha256.clone())
    }

    pub fn with_updated_bindings(
        &self,
        ech_config_list_b64: Option<String>,
        tls_spki_sha256: Option<String>,
    ) -> Self {
        let normalized_spki = normalize_sha256_hex(tls_spki_sha256.as_deref());
        if ech_config_list_b64 == self.ech_config_list_b64 && normalized_spki == self.tls_spki_sha256
        {
            return self.clone();
        }
        let mut cloned = self.clone();
        cloned.ech_config_list_b64 = ech_config_list_b64;
        cloned.tls_spki_sha256 = normalized_spki;
        let ech_sha256 = cloned.ech_sha256();
        let ohttp_sha256 = cloned.ohttp_sha256();
        let report_data = match cloned.tls_spki_sha256.as_deref() {
            Some(spki) => expected_report_data_v3(
                &cloned.public_key_b64,
                &cloned.site_name,
                &cloned.boot_id,
                &ech_sha256,
                &ohttp_sha256,
                spki,
            ),
            None => expected_report_data_v2(
                &cloned.public_key_b64,
                &cloned.site_name,
                &cloned.boot_id,
                &ech_sha256,
                &ohttp_sha256,
            ),
        };
        cloned.sev_snp_report_b64 = read_sev_snp_report(&report_data);
        cloned
    }

    pub fn ohttp_secret_key(&self) -> &[u8; 32] {
        &self.ohttp_secret_key
    }

    pub fn ech_sha256(&self) -> String {
        self.ech_config_list_b64
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| sha256_hex(s.trim().as_bytes()))
            .unwrap_or_else(|| ZERO_SHA256.to_string())
    }

    pub fn ohttp_sha256(&self) -> String {
        sha256_hex(&self.ohttp_key_config_list)
    }

    pub fn signed_attestation_json(&self) -> serde_json::Value {
        self.signed_attestation_json_with_live(
            &self.runtime_invariants,
            self.ram_only,
            self.readonly_root,
            self.swap_bytes,
        )
    }

    pub fn signed_live_attestation_json(&self) -> serde_json::Value {
        let live_invariants = collect_live_runtime_invariants();
        let live_swap_bytes = read_swap_bytes();
        let live_readonly_root = is_root_readonly();
        let live_ram_only = live_readonly_root
            && live_swap_bytes == 0
            && self.mlockall_active
            && self.rlimit_core_zero
            && live_invariants.zero_writable_block_mounts
            && live_invariants.zero_swap;
        self.signed_attestation_json_with_live(
            &live_invariants,
            live_ram_only,
            live_readonly_root,
            live_swap_bytes,
        )
    }

    pub fn signed_attestation_json_with_invariants(
        &self,
        runtime_invariants: &RuntimeInvariants,
    ) -> serde_json::Value {
        let ram_only = self.readonly_root
            && self.swap_bytes == 0
            && self.mlockall_active
            && self.rlimit_core_zero
            && runtime_invariants.zero_writable_block_mounts
            && runtime_invariants.zero_swap;
        self.signed_attestation_json_with_live(
            runtime_invariants,
            ram_only,
            self.readonly_root,
            self.swap_bytes,
        )
    }

    pub fn signed_attestation_json_with_live(
        &self,
        runtime_invariants: &RuntimeInvariants,
        ram_only: bool,
        readonly_root: bool,
        swap_bytes: u64,
    ) -> serde_json::Value {
        let attested_at = current_iso8601();
        let ech_sha = self.ech_sha256();
        let ohttp_sha = self.ohttp_sha256();
        let invariants_digest = runtime_invariants.invariants_digest_hex.clone();
        let vault_seqs = elektrine_core::runtime_invariants::read_canonical_vault_seqs();

        let mut canonical_fields: BTreeMap<&str, String> = BTreeMap::new();
        canonical_fields.insert("attested_at", attested_at.clone());
        canonical_fields.insert("binary_sha256", self.binary_sha256.clone());
        canonical_fields.insert("boot_id", self.boot_id.clone());
        canonical_fields.insert("booted_at", self.booted_at.clone());
        canonical_fields.insert("ech_sha256", ech_sha.clone());
        canonical_fields.insert("kernel_release", self.kernel_release.clone());
        canonical_fields.insert("mlockall_active", self.mlockall_active.to_string());
        canonical_fields.insert("ohttp_sha256", ohttp_sha.clone());
        canonical_fields.insert("ram_only", ram_only.to_string());
        canonical_fields.insert("readonly_root", readonly_root.to_string());
        canonical_fields.insert("rlimit_core_zero", self.rlimit_core_zero.to_string());
        canonical_fields.insert("runtime_invariants_digest", invariants_digest.clone());
        if let Some(ref report) = self.sev_snp_report_b64 {
            canonical_fields.insert("sev_snp_report", report.clone());
        }
        canonical_fields.insert("site_name", self.site_name.clone());
        canonical_fields.insert("swap_bytes", swap_bytes.to_string());
        if let Some(ref spki) = self.tls_spki_sha256 {
            canonical_fields.insert("tls_spki_sha256", spki.clone());
        }
        if let Some(ref vs) = vault_seqs {
            canonical_fields.insert("vault_seqs", vs.clone());
        }

        let mut canonical = String::from(EDGE_ATTEST_VERSION);
        canonical.push('\n');
        for (k, v) in &canonical_fields {
            canonical.push_str(k);
            canonical.push('=');
            canonical.push_str(v);
            canonical.push('\n');
        }

        let signing_key = SigningKey::from_bytes(&self.signing_key_seed);
        let sig = signing_key.sign(canonical.as_bytes());
        let sig_b64 = BASE64.encode(&sig.to_bytes());

        let mut measurements = serde_json::json!({
            "site_name": self.site_name,
            "boot_id": self.boot_id,
            "booted_at": self.booted_at,
            "attested_at": attested_at,
            "kernel_release": self.kernel_release,
            "binary_sha256": self.binary_sha256,
            "ech_sha256": ech_sha,
            "ohttp_sha256": ohttp_sha,
            "ram_only": ram_only,
            "readonly_root": readonly_root,
            "mlockall_active": self.mlockall_active,
            "rlimit_core_zero": self.rlimit_core_zero,
            "swap_bytes": swap_bytes,
            "runtime_invariants_digest": invariants_digest,
        });
        if let Some(ref report) = self.sev_snp_report_b64 {
            measurements["sev_snp_report"] = serde_json::Value::String(report.clone());
        }
        if let Some(ref spki) = self.tls_spki_sha256 {
            measurements["tls_spki_sha256"] = serde_json::Value::String(spki.clone());
        }
        if let Some(ref vs) = vault_seqs {
            measurements["vault_seqs"] = serde_json::Value::String(vs.clone());
        }

        serde_json::json!({
            "version": EDGE_ATTEST_VERSION,
            "public_key": self.public_key_b64,
            "signature": sig_b64,
            "measurements": measurements,
            "runtime_invariants": runtime_invariants,
            "runtime_invariants_digest": invariants_digest,
        })
    }
}

pub fn expected_report_data_v2(
    public_key_b64: &str,
    site_name: &str,
    boot_id: &str,
    ech_sha256: &str,
    ohttp_sha256: &str,
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"elektrine-edge-sev-snp-v2\0");
    h.update(public_key_b64.as_bytes());
    h.update(b"\0");
    h.update(site_name.trim().to_ascii_lowercase().as_bytes());
    h.update(b"\0");
    h.update(boot_id.as_bytes());
    h.update(b"\0");
    h.update(ech_sha256.to_ascii_lowercase().as_bytes());
    h.update(b"\0");
    h.update(ohttp_sha256.to_ascii_lowercase().as_bytes());
    h.finalize().into()
}

pub fn expected_report_data_v3(
    public_key_b64: &str,
    site_name: &str,
    boot_id: &str,
    ech_sha256: &str,
    ohttp_sha256: &str,
    tls_spki_sha256: &str,
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"elektrine-edge-sev-snp-v3\0");
    h.update(public_key_b64.as_bytes());
    h.update(b"\0");
    h.update(site_name.trim().to_ascii_lowercase().as_bytes());
    h.update(b"\0");
    h.update(boot_id.as_bytes());
    h.update(b"\0");
    h.update(ech_sha256.to_ascii_lowercase().as_bytes());
    h.update(b"\0");
    h.update(ohttp_sha256.to_ascii_lowercase().as_bytes());
    h.update(b"\0");
    h.update(tls_spki_sha256.to_ascii_lowercase().as_bytes());
    h.finalize().into()
}

pub fn load_tls_spki_sha256(
    cert_file: Option<&str>,
    platform_cert_dir: Option<&std::path::Path>,
) -> Option<String> {
    if let Some(path) = cert_file.filter(|s| !s.trim().is_empty())
        && let Ok(pem) = fs::read_to_string(path)
        && let Some(spki) = spki_sha256_from_pem(&pem)
    {
        return Some(spki);
    }
    if let Some(dir) = platform_cert_dir {
        for path in [
            dir.join("platform-enclave.fullchain.pem"),
            std::path::PathBuf::from("/run/elektrine/edge-acme/acme-leaf.crt"),
            dir.join("acme-leaf.crt"),
        ] {
            if let Ok(pem) = fs::read_to_string(path)
                && let Some(spki) = spki_sha256_from_pem(&pem)
            {
                return Some(spki);
            }
        }
    }
    None
}

pub fn spki_sha256_from_pem(pem: &str) -> Option<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(BEGIN)? + BEGIN.len();
    let rest = &pem[start..];
    let end = rest.find(END)?;
    let b64: String = rest[..end].chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = BASE64.decode(b64.as_bytes()).ok()?;
    spki_sha256_from_cert_der(&der)
}

pub fn spki_sha256_from_cert_der(der: &[u8]) -> Option<String> {
    let (cert_tag, cert_val, _) = parse_der_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = parse_der_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT Version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = parse_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, _, rest) = parse_der_tlv(tbs)?;
        tbs = rest;
    }
    // Next element is SubjectPublicKeyInfo (SEQUENCE)
    let (spki_tag, _, rest) = parse_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return None;
    }
    let spki_len = tbs.len().checked_sub(rest.len())?;
    Some(sha256_hex(&tbs[..spki_len]))
}

fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let len_byte = *input.get(1)?;
    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        (2 + count, len)
    };
    let end = header_len.checked_add(value_len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

fn normalize_sha256_hex(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s)
    } else {
        None
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn current_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_iso8601(secs)
}

fn format_unix_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn hash_self_exe() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| fs::read(p).ok())
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_else(|| ZERO_SHA256.to_string())
}

fn read_kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| std::env::consts::OS.to_string())
}

fn parse_swap_read_result(res: std::io::Result<String>, fail_closed: bool) -> u64 {
    match res {
        Ok(content) => {
            let mut total = 0u64;
            for line in content.lines().skip(1) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let cols: Vec<&str> = trimmed.split_whitespace().collect();
                if cols.len() >= 3 {
                    let kb = cols[2].parse::<u64>().unwrap_or(1);
                    total = total.saturating_add(kb.saturating_mul(1024));
                } else {
                    total = total.saturating_add(1024);
                }
            }
            total
        }
        Err(_) if fail_closed => u64::MAX,
        Err(_) => 0,
    }
}

fn read_swap_bytes() -> u64 {
    parse_swap_read_result(fs::read_to_string("/proc/swaps"), cfg!(target_os = "linux"))
}

fn is_root_readonly() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
            let mut last_root_ro = false;
            for line in mounts.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 && cols[1] == "/" {
                    last_root_ro = cols[3].split(',').any(|opt| opt == "ro");
                }
            }
            return last_root_ro;
        }
    }
    false
}

fn enforce_memory_hardening() -> (bool, bool) {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `mlockall`, `setrlimit(RLIMIT_CORE)`, and `prctl(PR_SET_DUMPABLE)` take plain scalar/POD arguments.
        let mlock_ok = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) == 0 };
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let core_ok = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) == 0 };
        let dumpable_ok = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 };
        (mlock_ok, core_ok && dumpable_ok)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (false, false)
    }
}

#[cfg(target_os = "linux")]
fn read_sev_snp_report(report_data: &[u8; 64]) -> Option<String> {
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
fn read_sev_snp_report(_report_data: &[u8; 64]) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[test]
    fn signed_attestation_verifies_ed25519_and_binds_ohttp_and_ech_hashes() {
        let id = EdgeRuntimeIdentity::generate("Edge-EU1", 1, Some("AAE=".to_string()));
        let payload = id.signed_attestation_json();

        assert_eq!(payload["version"], EDGE_ATTEST_VERSION);
        let pub_bytes = BASE64.decode(payload["public_key"].as_str().unwrap().as_bytes()).unwrap();
        let sig_bytes = BASE64.decode(payload["signature"].as_str().unwrap().as_bytes()).unwrap();
        let vk = VerifyingKey::from_bytes(&pub_bytes.try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(&sig_bytes.try_into().unwrap());

        let m = payload["measurements"].as_object().unwrap();
        assert_eq!(m["site_name"], "edge-eu1");
        assert_eq!(m["ech_sha256"], id.ech_sha256());
        assert_eq!(m["ohttp_sha256"], id.ohttp_sha256());
        assert_eq!(
            m["runtime_invariants_digest"],
            id.runtime_invariants.invariants_digest_hex
        );
        assert_eq!(
            payload["runtime_invariants_digest"],
            id.runtime_invariants.invariants_digest_hex
        );
        let parsed_inv: RuntimeInvariants =
            serde_json::from_value(payload["runtime_invariants"].clone()).unwrap();
        assert!(parsed_inv.verify_digest());
        assert_eq!(
            parsed_inv.invariants_digest_hex,
            id.runtime_invariants.invariants_digest_hex
        );

        let mut canonical = String::from(EDGE_ATTEST_VERSION);
        canonical.push('\n');
        let mut sorted: BTreeMap<&str, &serde_json::Value> = BTreeMap::new();
        for (k, v) in m {
            sorted.insert(k.as_str(), v);
        }
        for (k, v) in sorted {
            let s = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                _ => v.to_string(),
            };
            canonical.push_str(&format!("{k}={s}\n"));
        }

        assert!(vk.verify(canonical.as_bytes(), &sig).is_ok());

        // Tampering with runtime_invariants_digest breaks signature verification.
        let tampered = canonical.replace(
            &id.runtime_invariants.invariants_digest_hex,
            &"f".repeat(64),
        );
        assert!(vk.verify(tampered.as_bytes(), &sig).is_err());

        let rd_a = expected_report_data_v2(&id.public_key_b64, "edge-eu1", &id.boot_id, &id.ech_sha256(), &id.ohttp_sha256());
        let rd_b = expected_report_data_v2(&id.public_key_b64, "edge-eu2", &id.boot_id, &id.ech_sha256(), &id.ohttp_sha256());
        assert_ne!(rd_a, rd_b);
    }

    #[test]
    fn extracts_spki_sha256_from_x509_der_and_binds_v3_report_data() {
        fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 128 {
                out.push(content.len() as u8);
            } else {
                let len_bytes = (content.len() as u32).to_be_bytes();
                let start = len_bytes.iter().position(|&b| b != 0).unwrap_or(3);
                let slice = &len_bytes[start..];
                out.push(0x80 | (slice.len() as u8));
                out.extend_from_slice(slice);
            }
            out.extend_from_slice(content);
            out
        }

        let spki = der_tlv(0x30, &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x03, 0x00, 0xaa, 0xbb]);
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02])); // v3
        tbs_body.extend_from_slice(&der_tlv(0x02, &[0x01])); // serial
        tbs_body.extend_from_slice(&der_tlv(0x30, &[0x05, 0x00])); // sig alg
        tbs_body.extend_from_slice(&der_tlv(0x30, &[])); // issuer
        tbs_body.extend_from_slice(&der_tlv(0x30, &[])); // validity
        tbs_body.extend_from_slice(&der_tlv(0x30, &[])); // subject
        tbs_body.extend_from_slice(&spki); // SPKI
        let tbs = der_tlv(0x30, &tbs_body);
        let cert = der_tlv(0x30, &tbs);

        let expected_spki = sha256_hex(&spki);
        assert_eq!(spki_sha256_from_cert_der(&cert).as_deref(), Some(expected_spki.as_str()));

        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            BASE64.encode(&cert)
        );
        assert_eq!(spki_sha256_from_pem(&pem).as_deref(), Some(expected_spki.as_str()));

        let id = EdgeRuntimeIdentity::generate("edge-ca1", 1, None)
            .with_updated_bindings(None, Some(expected_spki.clone()));
        let payload = id.signed_attestation_json();
        assert_eq!(payload["measurements"]["tls_spki_sha256"], expected_spki);

        let rd_v2 = expected_report_data_v2(&id.public_key_b64, "edge-ca1", &id.boot_id, &id.ech_sha256(), &id.ohttp_sha256());
        let rd_v3 = expected_report_data_v3(&id.public_key_b64, "edge-ca1", &id.boot_id, &id.ech_sha256(), &id.ohttp_sha256(), &expected_spki);
        assert_ne!(rd_v2, rd_v3);
    }

    #[test]
    fn swap_read_fails_closed_on_linux_and_live_attestation_reflects_live_swap_and_ram_only() {
        let err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert_eq!(parse_swap_read_result(Err(err), true), u64::MAX);
        let err2 = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        assert_eq!(parse_swap_read_result(Err(err2), false), 0);
        assert_eq!(
            parse_swap_read_result(
                Ok("Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t2048\t0\t-2\n".to_string()),
                true
            ),
            2048 * 1024
        );

        let mut id = EdgeRuntimeIdentity::generate("edge-live", 1, None);
        id.ram_only = true;
        id.readonly_root = true;
        id.mlockall_active = true;
        id.rlimit_core_zero = true;
        id.swap_bytes = 0;

        let dirty_inv = RuntimeInvariants::from_inputs(
            "/dev/vda1 / ext4 rw 0 0\n",
            "SwapTotal: 4096 kB\n",
            &[],
            &[],
        );
        let live_payload = id.signed_attestation_json_with_live(&dirty_inv, false, false, 4096 * 1024);
        assert_eq!(live_payload["measurements"]["ram_only"], false);
        assert_eq!(live_payload["measurements"]["readonly_root"], false);
        assert_eq!(live_payload["measurements"]["swap_bytes"], 4096 * 1024);

        let inv_only_payload = id.signed_attestation_json_with_invariants(&dirty_inv);
        assert_eq!(inv_only_payload["measurements"]["ram_only"], false);
    }
}
