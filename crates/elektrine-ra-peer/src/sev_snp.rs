//! AMD SEV-SNP hardware report parser, offline `ARK -> ASK -> VCEK -> Report`
//! cryptographic verifier, `/dev/sev-guest` ioctl client (`SNP_GET_EXT_REPORT` +
//! `SNP_GET_REPORT`), and one-time AMD KDS self-certificate-chain fetcher.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::HEXLOWER;
use ring::signature::{self, UnparsedPublicKey};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::x509::{CertPubKey, decode_pem_certificates, parse_x509_der, verify_cert_signed_by};

pub const SEV_SNP_REPORT_LEN: usize = 1184;
pub const SEV_SNP_SIGNED_BODY_LEN: usize = 672;
const SIG_ALGO_ECDSA_P384_SHA384: u32 = 1;
const POLICY_MIGRATE_MA_BIT: u64 = 1 << 18;
const POLICY_DEBUG_BIT: u64 = 1 << 19;

/// Official AMD Root Key (ARK) DER SHA-256 fingerprints (lowercase hex) matching
/// `apps/elektrine/lib/elektrine/security/sev_snp.ex`.
pub const ARK_FP_MILAN: &str = "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd";
pub const ARK_FP_GENOA: &str = "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1";
pub const ARK_FP_TURIN: &str = "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum AmdGeneration {
    Milan,
    Genoa,
    Turin,
}

impl AmdGeneration {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Milan => "Milan",
            Self::Genoa => "Genoa",
            Self::Turin => "Turin",
        }
    }

    pub fn default_ark_fingerprint(self) -> &'static str {
        match self {
            Self::Milan => ARK_FP_MILAN,
            Self::Genoa => ARK_FP_GENOA,
            Self::Turin => ARK_FP_TURIN,
        }
    }

    pub fn default_min_tcb_floor(self) -> SevSnpTcb {
        // CVE-2024-56161 safe baselines matching `Elektrine.Security.SevSnp`.
        match self {
            Self::Milan => SevSnpTcb {
                fmc_spl: 0,
                bl_spl: 4,
                tee_spl: 0,
                snp_spl: 24,
                ucode_spl: 213,
            },
            Self::Genoa => SevSnpTcb {
                fmc_spl: 0,
                bl_spl: 10,
                tee_spl: 0,
                snp_spl: 24,
                ucode_spl: 84,
            },
            Self::Turin => SevSnpTcb {
                fmc_spl: 0,
                bl_spl: 4,
                tee_spl: 0,
                snp_spl: 4,
                ucode_spl: 16,
            },
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::Milan, Self::Genoa, Self::Turin]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SevSnpTcb {
    pub fmc_spl: u8,
    pub bl_spl: u8,
    pub tee_spl: u8,
    pub snp_spl: u8,
    pub ucode_spl: u8,
}

impl SevSnpTcb {
    pub fn decode(raw: &[u8; 8], cpu_gen: AmdGeneration) -> Self {
        match cpu_gen {
            AmdGeneration::Turin => Self {
                fmc_spl: raw[0],
                bl_spl: raw[1],
                tee_spl: raw[2],
                snp_spl: raw[3],
                ucode_spl: raw[7],
            },
            AmdGeneration::Milan | AmdGeneration::Genoa => Self {
                fmc_spl: 0,
                bl_spl: raw[0],
                tee_spl: raw[1],
                snp_spl: raw[6],
                ucode_spl: raw[7],
            },
        }
    }

    pub fn decode_optional(raw: &[u8; 8], cpu_gen: AmdGeneration) -> Option<Self> {
        if raw.iter().all(|&b| b == 0) {
            None
        } else {
            Some(Self::decode(raw, cpu_gen))
        }
    }

    pub fn meets_floor(self, floor: Self) -> bool {
        self.fmc_spl >= floor.fmc_spl
            && self.bl_spl >= floor.bl_spl
            && self.tee_spl >= floor.tee_spl
            && self.snp_spl >= floor.snp_spl
            && self.ucode_spl >= floor.ucode_spl
    }
}

/// Self-contained AMD SEV-SNP attestation bundle transmitted by a peer during RA handshake.
/// All certificates are public signed artifacts verified offline against hardcoded AMD ARKs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SevSnpAttestationBundle {
    pub generation: AmdGeneration,
    pub report_bytes: Vec<u8>,
    pub vcek_der: Vec<u8>,
    pub ask_der: Vec<u8>,
    pub ark_der: Vec<u8>,
}

impl SevSnpAttestationBundle {
    pub fn sha256_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"elektrine-ra-bundle-v1\0");
        h.update(self.generation.as_str().as_bytes());
        h.update(b"\0");
        h.update((self.report_bytes.len() as u32).to_be_bytes());
        h.update(&self.report_bytes);
        h.update((self.vcek_der.len() as u32).to_be_bytes());
        h.update(&self.vcek_der);
        h.update((self.ask_der.len() as u32).to_be_bytes());
        h.update(&self.ask_der);
        h.update((self.ark_der.len() as u32).to_be_bytes());
        h.update(&self.ark_der);
        h.finalize().into()
    }
}

#[derive(Debug, Clone)]
pub struct SevSnpReport {
    pub version: u32,
    pub policy: u64,
    pub vmpl: u32,
    pub report_data: [u8; 64],
    pub measurement: [u8; 48],
    pub current_tcb_raw: [u8; 8],
    pub reported_tcb_raw: [u8; 8],
    pub committed_tcb_raw: [u8; 8],
    pub launch_tcb_raw: [u8; 8],
    pub chip_id: [u8; 64],
    pub sig_fixed_be: [u8; 96],
}

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub pinned_ark_fingerprints: HashMap<AmdGeneration, String>,
    pub allowed_measurements: Vec<[u8; 48]>,
    pub allow_unpinned_measurements: bool,
    pub enforce_tcb_floors: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        let mut fps = HashMap::new();
        for g in AmdGeneration::all() {
            fps.insert(g, g.default_ark_fingerprint().to_string());
        }
        Self {
            pinned_ark_fingerprints: fps,
            allowed_measurements: Vec::new(),
            allow_unpinned_measurements: false,
            enforce_tcb_floors: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReportSummary {
    pub generation: AmdGeneration,
    pub measurement: [u8; 48],
    pub chip_id: [u8; 64],
    pub reported_tcb: SevSnpTcb,
    pub vcek_sha256: [u8; 32],
}

/// Computes the canonical 64-byte `REPORT_DATA` binding for a peer RA Ed25519 public key.
pub fn expected_peer_report_data(role: &str, ed25519_pub: &[u8; 32]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"elektrine-ra-peer-v1\0");
    h.update(role.trim().to_ascii_lowercase().as_bytes());
    h.update(b"\0");
    h.update(ed25519_pub);
    h.finalize().into()
}

/// Parses and structurally validates a raw 1184-byte AMD SEV-SNP ABI report.
pub fn parse_sev_snp_report(raw: &[u8]) -> Result<SevSnpReport, String> {
    if raw.len() != SEV_SNP_REPORT_LEN {
        return Err(format!(
            "invalid SEV-SNP report size: expected {SEV_SNP_REPORT_LEN}, got {}",
            raw.len()
        ));
    }

    let version = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    if !(2..=5).contains(&version) {
        return Err(format!("unsupported SEV-SNP report version {version}"));
    }

    let policy = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    if (policy & POLICY_DEBUG_BIT) != 0 {
        return Err("SEV-SNP guest has DEBUG policy bit enabled".to_string());
    }
    if (policy & POLICY_MIGRATE_MA_BIT) != 0 {
        return Err("SEV-SNP guest has MIGRATE_MA policy bit enabled".to_string());
    }

    let vmpl = u32::from_le_bytes(raw[48..52].try_into().unwrap());
    if vmpl != 0 {
        return Err(format!("SEV-SNP report VMPL must be 0, got {vmpl}"));
    }

    let sig_algo = u32::from_le_bytes(raw[52..56].try_into().unwrap());
    if sig_algo != SIG_ALGO_ECDSA_P384_SHA384 {
        return Err(format!("unsupported SEV-SNP signature_algo {sig_algo}"));
    }

    let flags = u32::from_le_bytes(raw[72..76].try_into().unwrap());
    let signing_key = (flags >> 2) & 0x7;
    if signing_key != 0 {
        return Err(format!(
            "unsupported SEV-SNP signing_key {signing_key} (expected VCEK=0)"
        ));
    }

    let mut current_tcb_raw = [0u8; 8];
    current_tcb_raw.copy_from_slice(&raw[56..64]);
    let mut report_data = [0u8; 64];
    report_data.copy_from_slice(&raw[80..144]);
    let mut measurement = [0u8; 48];
    measurement.copy_from_slice(&raw[144..192]);
    let mut reported_tcb_raw = [0u8; 8];
    reported_tcb_raw.copy_from_slice(&raw[384..392]);
    let mut chip_id = [0u8; 64];
    chip_id.copy_from_slice(&raw[416..480]);
    if chip_id.iter().all(|&b| b == 0) {
        return Err("SEV-SNP report chip_id is all zeros".to_string());
    }
    let mut committed_tcb_raw = [0u8; 8];
    committed_tcb_raw.copy_from_slice(&raw[480..488]);
    let mut launch_tcb_raw = [0u8; 8];
    launch_tcb_raw.copy_from_slice(&raw[496..504]);

    let r_le = &raw[672..744];
    let s_le = &raw[744..816];
    if !r_le[48..].iter().all(|&b| b == 0) || !s_le[48..].iter().all(|&b| b == 0) {
        return Err("SEV-SNP ECDSA P-384 signature has non-zero high padding bytes".to_string());
    }
    let mut sig_fixed_be = [0u8; 96];
    for i in 0..48 {
        sig_fixed_be[i] = r_le[47 - i];
        sig_fixed_be[48 + i] = s_le[47 - i];
    }

    Ok(SevSnpReport {
        version,
        policy,
        vmpl,
        report_data,
        measurement,
        current_tcb_raw,
        reported_tcb_raw,
        committed_tcb_raw,
        launch_tcb_raw,
        chip_id,
        sig_fixed_be,
    })
}

fn verify_tcb_floors(parsed: &SevSnpReport, cpu_gen: AmdGeneration) -> Result<SevSnpTcb, String> {
    let floor = cpu_gen.default_min_tcb_floor();
    let current = SevSnpTcb::decode_optional(&parsed.current_tcb_raw, cpu_gen);
    let committed = SevSnpTcb::decode_optional(&parsed.committed_tcb_raw, cpu_gen);
    let launch = SevSnpTcb::decode_optional(&parsed.launch_tcb_raw, cpu_gen);
    let reported = SevSnpTcb::decode(&parsed.reported_tcb_raw, cpu_gen);

    if let Some(c) = current
        && !c.meets_floor(floor)
    {
        return Err(format!("current_tcb below minimum floor for {cpu_gen:?}"));
    }
    if let Some(c) = committed
        && !c.meets_floor(floor)
    {
        return Err(format!("committed_tcb below minimum floor for {cpu_gen:?}"));
    }
    if let Some(l) = launch
        && !l.meets_floor(floor)
    {
        return Err(format!("launch_tcb below minimum floor for {cpu_gen:?}"));
    }

    // Match `Elektrine.Security.SevSnp`: Milan hypervisors like Servury Blackbox pin
    // `reported_tcb.snp_spl = 23` via SNP_SET_EXT_CONFIG while running patched PSP
    // firmware (`committed_tcb` & `launch_tcb` both meet full Milan floor >= 24).
    let mut reported_floor = floor;
    if cpu_gen == AmdGeneration::Milan && committed.is_some() && launch.is_some() {
        reported_floor.snp_spl = reported_floor.snp_spl.min(23);
    }
    if !reported.meets_floor(reported_floor) {
        return Err(format!("reported_tcb below minimum floor for {cpu_gen:?}"));
    }

    Ok(reported)
}

/// Performs complete offline cryptographic verification of an AMD SEV-SNP attestation bundle.
pub fn verify_sev_snp_bundle(
    bundle: &SevSnpAttestationBundle,
    expected_report_data: &[u8; 64],
    opts: &VerifyOptions,
) -> Result<VerifiedReportSummary, String> {
    let parsed = parse_sev_snp_report(&bundle.report_bytes)?;

    if !bool::from(parsed.report_data.ct_eq(expected_report_data)) {
        return Err("SEV-SNP REPORT_DATA mismatch".to_string());
    }

    let reported_tcb = if opts.enforce_tcb_floors {
        verify_tcb_floors(&parsed, bundle.generation)?
    } else {
        SevSnpTcb::decode(&parsed.reported_tcb_raw, bundle.generation)
    };

    if opts.allowed_measurements.is_empty() {
        if !opts.allow_unpinned_measurements {
            return Err(
                "SEV-SNP measurement allowlist is empty (fail-closed; pin expected measurements)"
                    .to_string(),
            );
        }
    } else if !opts
        .allowed_measurements
        .iter()
        .any(|m| bool::from(m.ct_eq(&parsed.measurement)))
    {
        return Err(format!(
            "SEV-SNP measurement {} is not in pinned allowlist",
            HEXLOWER.encode(&parsed.measurement)
        ));
    }

    // 1. Verify ARK SHA-256 fingerprint against pinned root for this generation.
    let expected_ark_fp = opts
        .pinned_ark_fingerprints
        .get(&bundle.generation)
        .ok_or_else(|| format!("no pinned ARK fingerprint for {:?}", bundle.generation))?;
    let actual_ark_fp = HEXLOWER.encode(&Sha256::digest(&bundle.ark_der));
    if !bool::from(
        actual_ark_fp
            .as_bytes()
            .ct_eq(expected_ark_fp.to_ascii_lowercase().as_bytes()),
    ) {
        return Err(format!(
            "AMD ARK fingerprint mismatch for {:?}: got {actual_ark_fp}",
            bundle.generation
        ));
    }

    // 2. Parse X.509 DER certificates and verify ARK -> ASK -> VCEK trust chain,
    // BasicConstraints (cA=TRUE for ARK/ASK, cA=FALSE for VCEK), validity windows, and DN chaining.
    let ark = parse_x509_der(&bundle.ark_der).map_err(|e| format!("invalid ARK cert: {e}"))?;
    let ask = parse_x509_der(&bundle.ask_der).map_err(|e| format!("invalid ASK cert: {e}"))?;
    let vcek = parse_x509_der(&bundle.vcek_der).map_err(|e| format!("invalid VCEK cert: {e}"))?;

    if !ark.is_ca {
        return Err("ARK certificate lacks BasicConstraints cA=TRUE".to_string());
    }
    if !ask.is_ca {
        return Err("ASK certificate lacks BasicConstraints cA=TRUE".to_string());
    }
    if vcek.is_ca {
        return Err("VCEK leaf certificate must have BasicConstraints cA=FALSE".to_string());
    }

    verify_cert_signed_by(&ark, &ark).map_err(|e| format!("ARK self-signature invalid: {e}"))?;
    verify_cert_signed_by(&ask, &ark).map_err(|e| format!("ASK signature under ARK invalid: {e}"))?;
    verify_cert_signed_by(&vcek, &ask)
        .map_err(|e| format!("VCEK signature under ASK invalid: {e}"))?;

    // 3. Verify VCEK AMD custom extensions match report chip_id & reported_tcb.
    if bundle.generation == AmdGeneration::Turin && !parsed.chip_id[8..64].iter().all(|&b| b == 0) {
        return Err(
            "Turin SEV-SNP report chip_id trailing bytes [8..64] must be all zeros".to_string(),
        );
    }
    let hw_id = vcek
        .amd_ext
        .hw_id
        .as_deref()
        .ok_or_else(|| "VCEK certificate missing AMD hwID extension".to_string())?;
    let expected_chip_slice = match bundle.generation {
        AmdGeneration::Turin if hw_id.len() == 8 => &parsed.chip_id[..8],
        _ => &parsed.chip_id[..],
    };
    if hw_id.len() != expected_chip_slice.len() || !bool::from(hw_id.ct_eq(expected_chip_slice)) {
        return Err("VCEK hwID extension does not match SEV-SNP report chip_id".to_string());
    }

    if vcek.amd_ext.bl_spl != Some(reported_tcb.bl_spl)
        || vcek.amd_ext.tee_spl != Some(reported_tcb.tee_spl)
        || vcek.amd_ext.snp_spl != Some(reported_tcb.snp_spl)
        || vcek.amd_ext.ucode_spl != Some(reported_tcb.ucode_spl)
    {
        return Err("VCEK TCB SPL extensions do not match SEV-SNP reported_tcb".to_string());
    }
    if bundle.generation == AmdGeneration::Turin
        && vcek.amd_ext.fmc_spl != Some(reported_tcb.fmc_spl)
    {
        return Err(
            "VCEK fmcSPL extension missing or does not match Turin reported_tcb".to_string(),
        );
    }

    // 4. Verify ECDSA P-384 SHA-384 signature over report[0..672] using VCEK public key.
    let CertPubKey::EcP384Uncompressed(vcek_pub) = vcek.pub_key else {
        return Err("VCEK certificate does not carry an uncompressed P-384 public key".to_string());
    };
    let signed_body = &bundle.report_bytes[..SEV_SNP_SIGNED_BODY_LEN];
    UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, vcek_pub)
        .verify(signed_body, &parsed.sig_fixed_be)
        .map_err(|_| "SEV-SNP report ECDSA P-384 signature verification failed".to_string())?;

    let vcek_sha256: [u8; 32] = Sha256::digest(&bundle.vcek_der).into();
    Ok(VerifiedReportSummary {
        generation: bundle.generation,
        measurement: parsed.measurement,
        chip_id: parsed.chip_id,
        reported_tcb,
        vcek_sha256,
    })
}

/// Detects the physical AMD EPYC generation from the PSP-signed `CPUID_FAM_ID`
/// and `CPUID_MOD_ID` fields in a SEV-SNP report (version >= 3), falling back
/// to `/proc/cpuinfo` and finally `AmdGeneration::Milan`.
pub fn detect_amd_generation_from_report(raw: &[u8]) -> Option<AmdGeneration> {
    if raw.len() < SEV_SNP_REPORT_LEN {
        return None;
    }
    let version = u32::from_le_bytes(raw[0..4].try_into().ok()?);
    if version < 3 {
        return None;
    }
    let family = raw[392] as u32;
    let model = raw[393] as u32;
    match (family, model) {
        (26, _) => Some(AmdGeneration::Turin),
        (25, m) if (0x10..=0x1f).contains(&m) || (0xa0..=0xaf).contains(&m) => {
            Some(AmdGeneration::Genoa)
        }
        (25, m) if m <= 0x0f => Some(AmdGeneration::Milan),
        _ => None,
    }
}

/// Detects the local AMD SEV-SNP CPU generation from `/proc/cpuinfo` (defaults to Milan).
pub fn detect_local_amd_generation() -> AmdGeneration {
    let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") else {
        return AmdGeneration::Milan;
    };
    let mut family: Option<u32> = None;
    let mut model: Option<u32> = None;
    for line in cpuinfo.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key == "cpu family" && family.is_none() {
                family = val.parse().ok();
            } else if key == "model" && model.is_none() {
                model = val.parse().ok();
            }
            if family.is_some() && model.is_some() {
                break;
            }
        }
    }
    match (family, model) {
        (Some(26), _) => AmdGeneration::Turin,
        (Some(25), Some(m)) if (0x10..=0x1f).contains(&m) || (0xa0..=0xaf).contains(&m) => {
            AmdGeneration::Genoa
        }
        _ => AmdGeneration::Milan,
    }
}

/// Fetches a live SEV-SNP attestation report + VCEK/ASK/ARK cert chain from `/dev/sev-guest`
/// (preferring `SNP_GET_EXT_REPORT`, falling back to `SNP_GET_REPORT` + one-time AMD KDS
/// self-chain fetch or `ELEKTRINE_RA_CERT_CHAIN_PEM`).
#[cfg(target_os = "linux")]
pub fn capture_local_sev_snp_bundle(
    report_data: &[u8; 64],
) -> Result<SevSnpAttestationBundle, String> {
    let cpu_gen = detect_local_amd_generation();
    let self_verify_opts = VerifyOptions {
        allow_unpinned_measurements: true,
        ..Default::default()
    };

    // Try extended report first (zero outbound network if hypervisor caches VCEK/ASK/ARK).
    if let Ok((report_bytes, Some((vcek_der, ask_der, ark_der)))) =
        ioctl_get_ext_report(report_data)
    {
        let bundle = SevSnpAttestationBundle {
            generation: cpu_gen,
            report_bytes,
            vcek_der,
            ask_der,
            ark_der,
        };
        if verify_sev_snp_bundle(&bundle, report_data, &self_verify_opts).is_ok() {
            return Ok(bundle);
        }
    }

    let report_bytes = ioctl_get_report(report_data)?;
    let parsed = parse_sev_snp_report(&report_bytes)?;
    let cpu_gen = detect_amd_generation_from_report(&report_bytes).unwrap_or(cpu_gen);

    // Optional operator-supplied local cert bundle PEM (VCEK + ASK + ARK).
    if let Ok(pem_path) = std::env::var("ELEKTRINE_RA_CERT_CHAIN_PEM") {
        let trimmed = pem_path.trim();
        if !trimmed.is_empty()
            && let Ok(pem_bytes) = std::fs::read(trimmed)
            && let Ok(certs) = decode_pem_certificates(&pem_bytes)
            && certs.len() >= 3
        {
            let bundle = SevSnpAttestationBundle {
                generation: cpu_gen,
                report_bytes: report_bytes.clone(),
                vcek_der: certs[0].clone(),
                ask_der: certs[1].clone(),
                ark_der: certs[2].clone(),
            };
            verify_sev_snp_bundle(&bundle, report_data, &self_verify_opts)?;
            return Ok(bundle);
        }
    }

    // One-time startup fetch of our own public VCEK + ASK + ARK from AMD KDS.
    let mut generations = vec![cpu_gen];
    for fallback in AmdGeneration::all() {
        if fallback != cpu_gen {
            generations.push(fallback);
        }
    }
    let mut last_err = String::from("no generation matched");
    for candidate_gen in generations {
        match fetch_own_kds_certs(candidate_gen, &parsed) {
            Ok((vcek_der, ask_der, ark_der)) => {
                let bundle = SevSnpAttestationBundle {
                    generation: candidate_gen,
                    report_bytes: report_bytes.clone(),
                    vcek_der,
                    ask_der,
                    ark_der,
                };
                match verify_sev_snp_bundle(&bundle, report_data, &self_verify_opts) {
                    Ok(_) => return Ok(bundle),
                    Err(e) => last_err = e,
                }
            }
            Err(e) => last_err = e,
        }
    }
    Err(format!(
        "failed to obtain verified SEV-SNP cert chain: {last_err}"
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn capture_local_sev_snp_bundle(
    _report_data: &[u8; 64],
) -> Result<SevSnpAttestationBundle, String> {
    Err("/dev/sev-guest is only available on Linux AMD SEV-SNP hosts".to_string())
}

#[cfg(target_os = "linux")]
fn ioctl_get_report(report_data: &[u8; 64]) -> Result<Vec<u8>, String> {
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
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/sev-guest")
        .map_err(|e| format!("open /dev/sev-guest failed: {e}"))?;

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

    // SAFETY: Standard Linux `/dev/sev-guest` `SNP_GET_REPORT` ioctl with stack POD buffers.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), SNP_GET_REPORT as _, &mut ioctl_arg) };
    if rc != 0 {
        let os_err = std::io::Error::last_os_error();
        return Err(format!(
            "SNP_GET_REPORT ioctl failed (rc={rc}, err={os_err}, exitinfo2=0x{:x})",
            ioctl_arg.exitinfo2
        ));
    }

    let status = u32::from_le_bytes(resp.data[0..4].try_into().unwrap());
    let size = u32::from_le_bytes(resp.data[4..8].try_into().unwrap()) as usize;
    if status != 0 || !(SEV_SNP_REPORT_LEN..=3968).contains(&size) {
        return Err(format!(
            "SNP_GET_REPORT returned invalid envelope (status={status}, size={size})"
        ));
    }
    Ok(resp.data[32..32 + SEV_SNP_REPORT_LEN].to_vec())
}

#[cfg(target_os = "linux")]
type SevExtReportResult = (Vec<u8>, Option<(Vec<u8>, Vec<u8>, Vec<u8>)>);

#[cfg(target_os = "linux")]
fn ioctl_get_ext_report(report_data: &[u8; 64]) -> Result<SevExtReportResult, String> {
    use std::os::unix::io::AsRawFd;

    // AMD GHCB Spec Table: Cert Table Entry GUIDs (mixed-endian UUID wire layout).
    // VCEK: 63da758d-e664-4564-adc5-f4b93be8accd
    const GUID_VCEK: [u8; 16] = [
        0x8d, 0x75, 0xda, 0x63, 0x64, 0xe6, 0x64, 0x45, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac,
        0xcd,
    ];
    // ASK:  4ab7b379-bbac-4fe4-a02f-05aef327c782
    const GUID_ASK: [u8; 16] = [
        0x79, 0xb3, 0xb7, 0x4a, 0xac, 0xbb, 0xe4, 0x4f, 0xa0, 0x2f, 0x05, 0xae, 0xf3, 0x27, 0xc7,
        0x82,
    ];
    // ARK:  c0b406a4-a803-4952-9743-3fb6014cd0ae
    const GUID_ARK: [u8; 16] = [
        0xa4, 0x06, 0xb4, 0xc0, 0x03, 0xa8, 0x52, 0x49, 0x97, 0x43, 0x3f, 0xb6, 0x01, 0x4c, 0xd0,
        0xae,
    ];

    #[repr(C)]
    struct SnpReportReq {
        user_data: [u8; 64],
        vmpl: u32,
        rsvd: [u8; 28],
    }
    #[repr(C)]
    struct SnpExtReportReq {
        data: SnpReportReq,
        certs_address: u64,
        certs_len: u32,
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

    const SNP_GET_EXT_REPORT: libc::c_ulong = 0xC020_5302;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/sev-guest")
        .map_err(|e| format!("open /dev/sev-guest failed: {e}"))?;

    let mut certs_buf = vec![0u8; 16 * 1024];
    let mut req = SnpExtReportReq {
        data: SnpReportReq {
            user_data: *report_data,
            vmpl: 0,
            rsvd: [0u8; 28],
        },
        certs_address: certs_buf.as_mut_ptr() as u64,
        certs_len: certs_buf.len() as u32,
    };
    let mut resp = SnpReportResp { data: [0u8; 4000] };
    let mut ioctl_arg = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&mut req as *mut SnpExtReportReq) as u64,
        resp_data: (&mut resp as *mut SnpReportResp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: Standard Linux `/dev/sev-guest` `SNP_GET_EXT_REPORT` ioctl with owned buffers.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), SNP_GET_EXT_REPORT as _, &mut ioctl_arg) };
    if rc != 0 {
        return Err(format!("SNP_GET_EXT_REPORT ioctl failed (rc={rc})"));
    }

    let status = u32::from_le_bytes(resp.data[0..4].try_into().unwrap());
    let size = u32::from_le_bytes(resp.data[4..8].try_into().unwrap()) as usize;
    if status != 0 || !(SEV_SNP_REPORT_LEN..=3968).contains(&size) {
        return Err(format!(
            "SNP_GET_EXT_REPORT invalid envelope (status={status}, size={size})"
        ));
    }
    let report = resp.data[32..32 + SEV_SNP_REPORT_LEN].to_vec();

    let mut vcek: Option<Vec<u8>> = None;
    let mut ask: Option<Vec<u8>> = None;
    let mut ark: Option<Vec<u8>> = None;
    let mut pos = 0usize;
    while pos + 24 <= certs_buf.len() {
        let guid: [u8; 16] = certs_buf[pos..pos + 16].try_into().unwrap();
        let offset = u32::from_le_bytes(certs_buf[pos + 16..pos + 20].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(certs_buf[pos + 20..pos + 24].try_into().unwrap()) as usize;
        if guid.iter().all(|&b| b == 0) && offset == 0 && len == 0 {
            break;
        }
        if len > 0 && offset.checked_add(len).is_some_and(|e| e <= certs_buf.len()) {
            let slice = certs_buf[offset..offset + len].to_vec();
            let normalized = if slice.starts_with(b"-----BEGIN") {
                decode_pem_certificates(&slice)
                    .ok()
                    .and_then(|mut v| v.drain(..).next())
                    .unwrap_or(slice)
            } else {
                slice
            };
            if guid == GUID_VCEK {
                vcek = Some(normalized);
            } else if guid == GUID_ASK {
                ask = Some(normalized);
            } else if guid == GUID_ARK {
                ark = Some(normalized);
            }
        }
        pos += 24;
    }

    let triple = match (vcek, ask, ark) {
        (Some(v), Some(s), Some(r)) => Some((v, s, r)),
        _ => None,
    };
    Ok((report, triple))
}

#[allow(dead_code)]
type KdsCertTriple = (Vec<u8>, Vec<u8>, Vec<u8>);

#[allow(dead_code)]
fn fetch_own_kds_certs(
    cpu_gen: AmdGeneration,
    parsed: &SevSnpReport,
) -> Result<KdsCertTriple, String> {
    let tcb = SevSnpTcb::decode(&parsed.reported_tcb_raw, cpu_gen);
    let chip_hex = HEXLOWER.encode(&parsed.chip_id);

    let chain_path = format!("/vcek/v1/{}/cert_chain", cpu_gen.as_str());
    let chain_pem = https_get_kds(&chain_path)?;
    let chain_certs = decode_pem_certificates(&chain_pem)?;
    if chain_certs.len() < 2 {
        return Err("AMD KDS cert_chain returned fewer than 2 certificates".to_string());
    }
    let ask_der = chain_certs[0].clone();
    let ark_der = chain_certs[1].clone();

    let vcek_path = match cpu_gen {
        AmdGeneration::Turin => format!(
            "/vcek/v1/Turin/{}?fmcSPL={:02}&blSPL={:02}&teeSPL={:02}&snpSPL={:02}&ucodeSPL={:02}",
            &chip_hex[..16],
            tcb.fmc_spl,
            tcb.bl_spl,
            tcb.tee_spl,
            tcb.snp_spl,
            tcb.ucode_spl
        ),
        AmdGeneration::Milan | AmdGeneration::Genoa => format!(
            "/vcek/v1/{}/{}?blSPL={:02}&teeSPL={:02}&snpSPL={:02}&ucodeSPL={:02}",
            cpu_gen.as_str(),
            chip_hex,
            tcb.bl_spl,
            tcb.tee_spl,
            tcb.snp_spl,
            tcb.ucode_spl
        ),
    };
    let vcek_raw = https_get_kds(&vcek_path)?;
    let vcek_der = if vcek_raw.starts_with(b"-----BEGIN") {
        decode_pem_certificates(&vcek_raw)?
            .into_iter()
            .next()
            .ok_or_else(|| "empty VCEK PEM from AMD KDS".to_string())?
    } else {
        vcek_raw
    };
    Ok((vcek_der, ask_der, ark_der))
}

fn https_get_kds(path: &str) -> Result<Vec<u8>, String> {
    let host = "kdsintf.amd.com";
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("rustls protocol versions failed: {e}"))?
    .with_root_certificates(root_store)
    .with_no_client_auth();

    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| "invalid KDS hostname".to_string())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(tls_cfg), server_name)
        .map_err(|e| format!("TLS client init failed: {e}"))?;

    let addrs: Vec<_> = std::net::ToSocketAddrs::to_socket_addrs(&(host, 443))
        .map_err(|e| format!("DNS lookup for {host} failed: {e}"))?
        .collect();
    let mut tcp = None;
    let mut last_err = String::from("no addresses resolved");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let mut tcp = tcp.ok_or_else(|| format!("connect {host}:443 failed: {last_err}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: elektrine-ra-peer/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .map_err(|e| format!("KDS write failed: {e}"))?;
    tls.flush().map_err(|e| format!("KDS flush failed: {e}"))?;

    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if resp.len() + n > 256 * 1024 {
                    return Err("AMD KDS response exceeded 256 KiB".to_string());
                }
                resp.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !resp.is_empty() => break,
            Err(e) => return Err(format!("KDS read failed: {e}")),
        }
    }

    let hdr_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from AMD KDS".to_string())?;
    let status_line = std::str::from_utf8(&resp[..hdr_end])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(format!("AMD KDS returned HTTP {status_code} for {path}"));
    }
    let headers_str = std::str::from_utf8(&resp[..hdr_end]).unwrap_or("");
    let is_chunked = headers_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let raw_body = &resp[hdr_end + 4..];
    if is_chunked {
        decode_chunked_body(raw_body)
    } else {
        Ok(raw_body.to_vec())
    }
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked header".to_string());
        };
        let size_hex = std::str::from_utf8(&raw[pos..pos + crlf])
            .map_err(|_| "invalid chunk size utf8".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size hex: {size_hex}"))?;
        pos += crlf + 2;
        if size == 0 {
            break;
        }
        if pos + size + 2 > raw.len() {
            return Err("truncated chunk body".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
    Ok(out)
}

#[cfg(test)]
mod turin_tests {
    use super::*;
    use crate::handshake::test_fixtures::SyntheticAmdCa;
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PSS_SHA384, RsaKeyPair,
    };

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(val.len() + 5);
        out.push(tag);
        let len = val.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for p in parts {
            inner.extend_from_slice(p);
        }
        der_tlv(0x30, &inner)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(bytes.len() + 1);
        v.push(0);
        v.extend_from_slice(bytes);
        der_tlv(0x03, &v)
    }

    fn der_oid(val: &[u8]) -> Vec<u8> {
        der_tlv(0x06, val)
    }

    fn der_int_u8(v: u8) -> Vec<u8> {
        if v >= 0x80 {
            der_tlv(0x02, &[0x00, v])
        } else {
            der_tlv(0x02, &[v])
        }
    }

    fn build_turin_vcek(
        ask_key: &RsaKeyPair,
        vcek_pub: &[u8],
        hw_id: &[u8],
        fmc_spl: Option<u8>,
    ) -> Vec<u8> {
        let rsa_pss_alg = der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a])]);
        let name = |cn: &str| {
            let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
            der_seq(&[der_tlv(0x31, &attr)])
        };
        let spki = der_seq(&[
            der_seq(&[
                der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                der_oid(&[0x2b, 0x81, 0x04, 0x00, 0x22]),
            ]),
            der_bit_string(vcek_pub),
        ]);
        let amd_ext = |oid: &[u8], val: Vec<u8>| der_seq(&[der_oid(oid), der_tlv(0x04, &val)]);
        let bc_ext = der_seq(&[
            der_oid(&[0x55, 0x1d, 0x13]),
            der_tlv(0x01, &[0xff]),
            der_tlv(0x04, &der_seq(&[])),
        ]);
        let mut exts = vec![
            bc_ext,
            amd_ext(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x01], der_int_u8(6)),
            amd_ext(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x02], der_int_u8(0)),
            amd_ext(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x03], der_int_u8(8)),
            amd_ext(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x08], der_int_u8(20)),
            amd_ext(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x04], hw_id.to_vec()),
        ];
        if let Some(fmc) = fmc_spl {
            exts.push(amd_ext(
                &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x09],
                der_int_u8(fmc),
            ));
        }
        let tbs = der_seq(&[
            der_tlv(0xa0, &der_int_u8(2)),
            der_int_u8(1),
            rsa_pss_alg.clone(),
            name("Synthetic-AMD-ASK"),
            der_seq(&[
                der_tlv(0x17, b"200101000000Z"),
                der_tlv(0x17, b"491231235959Z"),
            ]),
            name("Synthetic-AMD-Turin-VCEK"),
            spki,
            der_tlv(0xa3, &der_seq(&exts)),
        ]);
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; ask_key.public().modulus_len()];
        ask_key.sign(&RSA_PSS_SHA384, &rng, &tbs, &mut sig).unwrap();
        der_seq(&[tbs, rsa_pss_alg, der_bit_string(&sig)])
    }

    fn build_turin_bundle(
        ca: &SyntheticAmdCa,
        report_data: [u8; 64],
        measurement: [u8; 48],
        chip_id: [u8; 64],
        vcek_fmc_spl: Option<u8>,
        report_fmc_spl: u8,
    ) -> SevSnpAttestationBundle {
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let vcek_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let vcek_der = build_turin_vcek(
            &ca.ask_ring,
            vcek_kp.public_key().as_ref(),
            &chip_id[..8],
            vcek_fmc_spl,
        );

        let mut report = vec![0u8; 1184];
        report[0..4].copy_from_slice(&3u32.to_le_bytes());
        report[52..56].copy_from_slice(&1u32.to_le_bytes());
        // Turin TCB layout: [fmc_spl, bl_spl, tee_spl, snp_spl, 0, 0, 0, ucode_spl]
        let tcb_raw = [report_fmc_spl, 6, 0, 8, 0, 0, 0, 20];
        report[56..64].copy_from_slice(&tcb_raw);
        report[80..144].copy_from_slice(&report_data);
        report[144..192].copy_from_slice(&measurement);
        report[384..392].copy_from_slice(&tcb_raw);
        report[416..480].copy_from_slice(&chip_id);
        report[480..488].copy_from_slice(&tcb_raw);
        report[496..504].copy_from_slice(&tcb_raw);

        let sig = vcek_kp.sign(&rng, &report[..672]).unwrap();
        let sig_be = sig.as_ref();
        for i in 0..48 {
            report[672 + i] = sig_be[47 - i];
            report[744 + i] = sig_be[95 - i];
        }

        SevSnpAttestationBundle {
            generation: AmdGeneration::Turin,
            report_bytes: report,
            vcek_der,
            ask_der: ca.ask_der.clone(),
            ark_der: ca.ark_der.clone(),
        }
    }

    #[test]
    fn m07_turin_requires_zero_chip_id_padding_and_strict_fmc_spl_match() {
        let ca = SyntheticAmdCa::generate();
        let rd = [0x42u8; 64];
        let meas = [0x7Au8; 48];
        let mut opts = VerifyOptions {
            allowed_measurements: vec![meas],
            ..Default::default()
        };
        opts.pinned_ark_fingerprints
            .insert(AmdGeneration::Turin, ca.ark_fp.clone());

        let mut valid_chip = [0u8; 64];
        valid_chip[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);

        // 1. Valid Turin bundle with zero chip_id[8..64] and matching fmc_spl succeeds.
        let ok_bundle = build_turin_bundle(&ca, rd, meas, valid_chip, Some(2), 2);
        assert!(verify_sev_snp_bundle(&ok_bundle, &rd, &opts).is_ok());

        // 2. Missing VCEK fmcSPL extension (None) MUST fail closed on Turin!
        let missing_fmc = build_turin_bundle(&ca, rd, meas, valid_chip, None, 2);
        let err_missing = verify_sev_snp_bundle(&missing_fmc, &rd, &opts).unwrap_err();
        assert!(err_missing.contains("fmcSPL"), "unexpected err: {err_missing}");

        // 3. Mismatched VCEK fmcSPL extension MUST fail closed on Turin!
        let mismatch_fmc = build_turin_bundle(&ca, rd, meas, valid_chip, Some(1), 2);
        let err_mismatch = verify_sev_snp_bundle(&mismatch_fmc, &rd, &opts).unwrap_err();
        assert!(err_mismatch.contains("fmcSPL"), "unexpected err: {err_mismatch}");

        // 4. Non-zero trailing bytes in Turin report chip_id[8..64] MUST fail closed!
        let mut dirty_chip = valid_chip;
        dirty_chip[8] = 0xFF;
        let dirty_bundle = build_turin_bundle(&ca, rd, meas, dirty_chip, Some(2), 2);
        let err_chip = verify_sev_snp_bundle(&dirty_bundle, &rd, &opts).unwrap_err();
        assert!(err_chip.contains("chip_id"), "unexpected err: {err_chip}");
    }
}
