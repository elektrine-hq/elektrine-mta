use zeroize::{Zeroize, Zeroizing};

pub const SNP_GET_REPORT: u64 = 0xC020_5300;
pub const SNP_GET_DERIVED_KEY: u64 = 0xC020_5301;

pub const ROOT_KEY_SELECT_VCEK: u32 = 0;
pub const GUEST_FIELD_GUEST_POLICY: u64 = 1 << 0;
pub const GUEST_FIELD_MEASUREMENT: u64 = 1 << 3;
pub const GUEST_FIELD_TCB_VERSION: u64 = 1 << 5;
pub const SEALING_FIELD_SELECT: u64 =
    GUEST_FIELD_GUEST_POLICY | GUEST_FIELD_MEASUREMENT | GUEST_FIELD_TCB_VERSION;
/// Chip + non-debug policy + TCB-floor hardware sealing key (omits `MEASUREMENT`),
/// strictly intended to be mixed with an operator-attested per-host wrap secret
/// (from the measurement-sealed `secrets` vault) so non-secret caches like
/// `caddy-cache` survive UKI upgrades without weakening SEV-SNP isolation.
pub const SEALING_FIELD_SELECT_UPGRADE_WRAP: u64 =
    GUEST_FIELD_GUEST_POLICY | GUEST_FIELD_TCB_VERSION;
pub const POLICY_SMT_BIT: u64 = 1 << 16;
pub const POLICY_MIGRATE_MA_BIT: u64 = 1 << 18;
pub const POLICY_DEBUG_BIT: u64 = 1 << 19;
pub const PLATFORM_INFO_SMT_BIT: u64 = 1 << 0;
/// AMD SEV-SNP ABI `ATTESTATION_REPORT.PLATFORM_INFO` is at offset `0x40` (64).
/// Offset `0x48` (72) is `FLAGS` (`AUTHOR_KEY_EN`, `MASK_CHIP_KEY`, `SIGNING_KEY`).
const REPORT_PLATFORM_INFO_OFFSET: usize = 64;
const REPORT_CURRENT_TCB_OFFSET: usize = 56;

pub const SEV_SNP_REPORT_BYTES: usize = 1184;
pub const SEV_SNP_RESP_HEADER_BYTES: usize = 32;

const REPORT_VERSION_OFFSET: usize = 0;
const REPORT_POLICY_OFFSET: usize = 8;
const REPORT_VMPL_OFFSET: usize = 48;
const REPORT_DATA_OFFSET: usize = 80;
const REPORT_MEASUREMENT_OFFSET: usize = 144;
const REPORT_REPORTED_TCB_OFFSET: usize = 384;
const REPORT_CPUID_FAM_ID_OFFSET: usize = 392;
const REPORT_CPUID_MOD_ID_OFFSET: usize = 393;
const REPORT_COMMITTED_TCB_OFFSET: usize = 480;
const REPORT_LAUNCH_TCB_OFFSET: usize = 496;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdCpuGeneration {
    Milan,
    Genoa,
    Turin,
    Unknown,
}

impl AmdCpuGeneration {
    /// Encodes the CVE-2024-56161 safe minimum `TCB_VERSION` u64 passed into
    /// `MSG_KEY_REQ.tcb_version` (when `GUEST_FIELD_TCB_VERSION` is set) so the
    /// AMD PSP itself refuses key derivation on downgraded microcode while
    /// preserving vault compatibility across forward firmware updates.
    ///
    /// For Milan, `snp_spl` is encoded as 23 (0x17) because hypervisors such as
    /// Servury Blackbox pin `REPORTED_TCB.snp_spl = 23` via `SNP_SET_EXT_CONFIG`
    /// while running `committed_tcb`/`launch_tcb` >= 24 (verified separately in
    /// software before key derivation), and `MSG_KEY_REQ` requires each
    /// component to be `<= REPORTED_TCB`.
    pub fn min_tcb_u64(self) -> Result<u64, String> {
        match self {
            AmdCpuGeneration::Milan => Ok(u64::from_le_bytes([4, 0, 0, 0, 0, 0, 23, 213])),
            AmdCpuGeneration::Genoa => Ok(u64::from_le_bytes([10, 0, 0, 0, 0, 0, 24, 84])),
            AmdCpuGeneration::Turin => Ok(u64::from_le_bytes([0, 4, 0, 4, 0, 0, 0, 16])),
            AmdCpuGeneration::Unknown => Err(
                "refusing SEV-SNP key derivation: unrecognized AMD CPU generation in attestation report or /proc/cpuinfo"
                    .to_string(),
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportedTcb {
    pub bl_spl: u8,
    pub tee_spl: u8,
    pub snp_spl: u8,
    pub ucode_spl: u8,
}

impl ReportedTcb {
    pub fn from_report_bytes(report: &[u8]) -> Result<Self, String> {
        Self::from_report_bytes_for_generation(report, AmdCpuGeneration::Milan)
    }

    pub fn from_report_bytes_for_generation(
        report: &[u8],
        generation: AmdCpuGeneration,
    ) -> Result<Self, String> {
        Self::from_offset_for_generation(report, REPORT_REPORTED_TCB_OFFSET, generation)
    }

    fn from_offset_for_generation(
        report: &[u8],
        offset: usize,
        generation: AmdCpuGeneration,
    ) -> Result<Self, String> {
        if report.len() < offset + 8 {
            return Err("SEV-SNP report truncated before TCB field".to_string());
        }
        let slice = &report[offset..offset + 8];
        match generation {
            AmdCpuGeneration::Turin => Ok(Self {
                bl_spl: slice[1],
                tee_spl: slice[2],
                snp_spl: slice[3],
                ucode_spl: slice[7],
            }),
            _ => Ok(Self {
                bl_spl: slice[0],
                tee_spl: slice[1],
                snp_spl: slice[6],
                ucode_spl: slice[7],
            }),
        }
    }

    fn from_optional_offset_for_generation(
        report: &[u8],
        offset: usize,
        generation: AmdCpuGeneration,
    ) -> Result<Option<Self>, String> {
        if report.len() < offset + 8 {
            return Ok(None);
        }
        let slice = &report[offset..offset + 8];
        if slice.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        Self::from_offset_for_generation(report, offset, generation).map(Some)
    }

    /// CVE-2024-56161 safe minimum TCB floors matching `Elektrine.Security.SevSnp`.
    pub fn check_min_floor(self, generation: AmdCpuGeneration) -> Result<(), String> {
        self.check_floor_with_snp_override(generation, None, "reported")
    }

    fn check_floor_with_snp_override(
        self,
        generation: AmdCpuGeneration,
        min_snp_override: Option<u8>,
        field_name: &str,
    ) -> Result<(), String> {
        let (min_bl, min_tee, default_min_snp, min_ucode, label) = match generation {
            AmdCpuGeneration::Milan => (4, 0, 24, 213, "Milan"),
            AmdCpuGeneration::Genoa => (10, 0, 24, 84, "Genoa"),
            AmdCpuGeneration::Turin => (4, 0, 4, 16, "Turin"),
            AmdCpuGeneration::Unknown => {
                return Err(
                    "refusing SEV-SNP key derivation: unrecognized AMD CPU generation in attestation report or /proc/cpuinfo"
                        .to_string(),
                );
            }
        };
        let min_snp = min_snp_override.unwrap_or(default_min_snp);

        if self.bl_spl >= min_bl
            && self.tee_spl >= min_tee
            && self.snp_spl >= min_snp
            && self.ucode_spl >= min_ucode
        {
            Ok(())
        } else {
            Err(format!(
                "refusing SEV-SNP key derivation: {field_name} TCB ({label}: bl={}, tee={}, snp={}, ucode={}) is below minimum safe floor (bl>={}, tee>={}, snp>={}, ucode>={})",
                self.bl_spl,
                self.tee_spl,
                self.snp_spl,
                self.ucode_spl,
                min_bl,
                min_tee,
                min_snp,
                min_ucode,
            ))
        }
    }
}

fn classify_amd_generation(family: u32, model: u32) -> AmdCpuGeneration {
    match (family, model) {
        (25, m) if m <= 0x0f => AmdCpuGeneration::Milan,
        (25, m) if (0x10..=0x1f).contains(&m) || (0xa0..=0xaf).contains(&m) => {
            AmdCpuGeneration::Genoa
        }
        (26, _) => AmdCpuGeneration::Turin,
        _ => AmdCpuGeneration::Unknown,
    }
}

/// Detects the physical AMD EPYC generation from the PSP-signed `CPUID_FAM_ID`
/// and `CPUID_MOD_ID` fields present in SEV-SNP attestation reports (version >= 3).
/// Unlike `/proc/cpuinfo`, this reflects the real host silicon even when QEMU
/// exposes a virtual `-cpu EPYC-v4` (family 23, model 1) CPUID to the guest.
pub fn detect_amd_generation_from_report_resp(raw_resp: &[u8]) -> AmdCpuGeneration {
    if raw_resp.len() < SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES {
        return AmdCpuGeneration::Unknown;
    }
    let report =
        &raw_resp[SEV_SNP_RESP_HEADER_BYTES..SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES];
    let Ok(ver_bytes): Result<[u8; 4], _> =
        report[REPORT_VERSION_OFFSET..REPORT_VERSION_OFFSET + 4].try_into()
    else {
        return AmdCpuGeneration::Unknown;
    };
    let version = u32::from_le_bytes(ver_bytes);
    if version < 3 {
        return AmdCpuGeneration::Unknown;
    }
    let fam = report[REPORT_CPUID_FAM_ID_OFFSET] as u32;
    let model = report[REPORT_CPUID_MOD_ID_OFFSET] as u32;
    if fam == 0 {
        return AmdCpuGeneration::Unknown;
    }
    classify_amd_generation(fam, model)
}

pub fn detect_amd_generation_from_cpuinfo(cpuinfo: &str) -> AmdCpuGeneration {
    let mut family: Option<u32> = None;
    let mut model: Option<u32> = None;
    for line in cpuinfo.lines() {
        let trimmed = line.trim();
        if family.is_none()
            && let Some(rest) = trimmed.strip_prefix("cpu family")
            && let Some((_, val)) = rest.split_once(':')
        {
            family = val.trim().parse::<u32>().ok();
        } else if model.is_none()
            && let Some(rest) = trimmed.strip_prefix("model")
            && !rest.starts_with(" name")
            && let Some((_, val)) = rest.split_once(':')
        {
            model = val.trim().parse::<u32>().ok();
        }
        if family.is_some() && model.is_some() {
            break;
        }
    }

    match (family, model) {
        (Some(f), Some(m)) => classify_amd_generation(f, m),
        _ => AmdCpuGeneration::Unknown,
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SnpGuestRequestIoctl {
    pub msg_version: u8,
    pub req_data: u64,
    pub resp_data: u64,
    pub exitinfo2: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SnpReportReq {
    pub user_data: [u8; 64],
    pub vmpl: u32,
    pub rsvd: [u8; 28],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SnpReportResp {
    pub data: [u8; 4000],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SnpDerivedKeyReq {
    pub root_key_select: u32,
    pub rsvd: u32,
    pub guest_field_select: u64,
    pub vmpl: u32,
    pub guest_svn: u32,
    pub tcb_version: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SnpDerivedKeyResp {
    pub data: [u8; 64],
}

#[derive(Clone)]
pub struct HardwareSealingKey {
    pub key: Zeroizing<[u8; 32]>,
    pub measurement: [u8; 48],
}

impl Zeroize for HardwareSealingKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.measurement.zeroize();
    }
}

/// Validates a raw `/dev/sev-guest` `SNP_GET_REPORT` response buffer, failing
/// closed if status is non-zero, size is invalid, `POLICY.DEBUG != 0`,
/// `POLICY.MIGRATE_MA != 0`, `VMPL != 0`, or the launch measurement is all zeros.
pub fn parse_report_policy_and_measurement(raw_resp: &[u8]) -> Result<(u64, [u8; 48]), String> {
    let (_version, policy, measurement, _tcb, _current, _committed, _launch) =
        parse_report_security_fields(raw_resp, AmdCpuGeneration::Milan, None)?;
    Ok((policy, measurement))
}

/// Validates a raw `/dev/sev-guest` `SNP_GET_REPORT` response buffer AND
/// enforces the minimum safe TCB floor for `generation` before allowing
/// `SNP_GET_DERIVED_KEY` to run.
pub fn parse_report_and_verify_tcb(
    raw_resp: &[u8],
    generation: AmdCpuGeneration,
) -> Result<(u64, [u8; 48], ReportedTcb), String> {
    parse_report_and_verify_tcb_with_challenge(raw_resp, generation, None)
}

/// Validates a raw `/dev/sev-guest` `SNP_GET_REPORT` response buffer, verifies
/// that `REPORT_DATA` echoes `expected_user_data` (when supplied), and enforces
/// the minimum safe TCB floor for `generation`.
pub fn parse_report_and_verify_tcb_with_challenge(
    raw_resp: &[u8],
    generation: AmdCpuGeneration,
    expected_user_data: Option<&[u8; 64]>,
) -> Result<(u64, [u8; 48], ReportedTcb), String> {
    let (_version, policy, measurement, tcb, current_tcb, committed_tcb, launch_tcb) =
        parse_report_security_fields(raw_resp, generation, expected_user_data)?;

    if let Some(current) = current_tcb {
        current.check_floor_with_snp_override(generation, None, "current")?;
    }
    if let Some(committed) = committed_tcb {
        committed.check_floor_with_snp_override(generation, None, "committed")?;
    }
    if let Some(launch) = launch_tcb {
        launch.check_floor_with_snp_override(generation, None, "launch")?;
    }

    // Match `Elektrine.Security.SevSnp`: Milan hypervisors such as Servury
    // Blackbox pin `reported_tcb.snp_spl = 23` via `SNP_SET_EXT_CONFIG` for
    // VCEK stability across PSP updates while running patched firmware
    // (`committed_tcb.snp_spl >= 24`, `launch_tcb.snp_spl >= 24`, `ucode_spl >= 213`).
    let reported_min_snp_override =
        if generation == AmdCpuGeneration::Milan && committed_tcb.is_some() && launch_tcb.is_some()
        {
            Some(23)
        } else {
            None
        };

    tcb.check_floor_with_snp_override(generation, reported_min_snp_override, "reported")?;
    Ok((policy, measurement, tcb))
}

#[allow(clippy::type_complexity)]
fn parse_report_security_fields(
    raw_resp: &[u8],
    generation: AmdCpuGeneration,
    expected_user_data: Option<&[u8; 64]>,
) -> Result<
    (
        u32,
        u64,
        [u8; 48],
        ReportedTcb,
        Option<ReportedTcb>,
        Option<ReportedTcb>,
        Option<ReportedTcb>,
    ),
    String,
> {
    if raw_resp.len() < SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES {
        return Err(format!(
            "SNP_GET_REPORT response buffer too small ({} bytes)",
            raw_resp.len()
        ));
    }
    let status = u32::from_le_bytes(
        raw_resp[0..4]
            .try_into()
            .map_err(|_| "invalid report status header".to_string())?,
    );
    if status != 0 {
        return Err(format!("SNP_GET_REPORT returned error status {status}"));
    }
    let report_size = u32::from_le_bytes(
        raw_resp[4..8]
            .try_into()
            .map_err(|_| "invalid report size header".to_string())?,
    ) as usize;
    if report_size != SEV_SNP_REPORT_BYTES {
        return Err(format!(
            "SNP_GET_REPORT returned unexpected report size {report_size} (expected {SEV_SNP_REPORT_BYTES})"
        ));
    }

    let report =
        &raw_resp[SEV_SNP_RESP_HEADER_BYTES..SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES];
    let version = u32::from_le_bytes(
        report[REPORT_VERSION_OFFSET..REPORT_VERSION_OFFSET + 4]
            .try_into()
            .map_err(|_| "invalid report version slice".to_string())?,
    );
    if let Some(expected) = expected_user_data {
        let actual = &report[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + 64];
        let mut diff = 0u8;
        for (&a, &b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(
                "refusing SEV-SNP key derivation: REPORT_DATA did not echo challenge nonce"
                    .to_string(),
            );
        }
    }

    let policy = u64::from_le_bytes(
        report[REPORT_POLICY_OFFSET..REPORT_POLICY_OFFSET + 8]
            .try_into()
            .map_err(|_| "invalid report policy slice".to_string())?,
    );
    if (policy & POLICY_DEBUG_BIT) != 0 {
        return Err("refusing SEV-SNP key derivation: guest POLICY.DEBUG bit is set".to_string());
    }
    if (policy & POLICY_MIGRATE_MA_BIT) != 0 {
        return Err(
            "refusing SEV-SNP key derivation: guest POLICY.MIGRATE_MA bit is set".to_string(),
        );
    }
    let require_smt_disabled = std::env::var("UKI_REQUIRE_SMT_DISABLED")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let platform_info = u64::from_le_bytes(
        report[REPORT_PLATFORM_INFO_OFFSET..REPORT_PLATFORM_INFO_OFFSET + 8]
            .try_into()
            .map_err(|_| "invalid report platform_info slice".to_string())?,
    );
    check_smt_disabled_policy(policy, platform_info, require_smt_disabled)?;

    let vmpl = u32::from_le_bytes(
        report[REPORT_VMPL_OFFSET..REPORT_VMPL_OFFSET + 4]
            .try_into()
            .map_err(|_| "invalid report vmpl slice".to_string())?,
    );
    if vmpl != 0 {
        return Err(format!(
            "refusing SEV-SNP key derivation: guest report VMPL={vmpl} (expected 0)"
        ));
    }

    let mut measurement = [0u8; 48];
    measurement.copy_from_slice(&report[REPORT_MEASUREMENT_OFFSET..REPORT_MEASUREMENT_OFFSET + 48]);
    if measurement.iter().all(|&b| b == 0) {
        return Err("refusing SEV-SNP key derivation: launch measurement is all zeros".to_string());
    }

    let tcb = ReportedTcb::from_report_bytes_for_generation(report, generation)?;
    let current_tcb = ReportedTcb::from_optional_offset_for_generation(
        report,
        REPORT_CURRENT_TCB_OFFSET,
        generation,
    )?;
    let committed_tcb = ReportedTcb::from_optional_offset_for_generation(
        report,
        REPORT_COMMITTED_TCB_OFFSET,
        generation,
    )?;
    let launch_tcb = ReportedTcb::from_optional_offset_for_generation(
        report,
        REPORT_LAUNCH_TCB_OFFSET,
        generation,
    )?;

    Ok((
        version,
        policy,
        measurement,
        tcb,
        current_tcb,
        committed_tcb,
        launch_tcb,
    ))
}

pub fn check_smt_disabled_policy(
    policy: u64,
    platform_info: u64,
    require_smt_disabled: bool,
) -> Result<(), String> {
    if require_smt_disabled
        && ((policy & POLICY_SMT_BIT) != 0 || (platform_info & PLATFORM_INFO_SMT_BIT) != 0)
    {
        return Err(
            "refusing SEV-SNP key derivation: SMT is enabled (UKI_REQUIRE_SMT_DISABLED=1)"
                .to_string(),
        );
    }
    Ok(())
}

/// Validates a 64-byte `MSG_KEY_RSP` buffer returned by `SNP_GET_DERIVED_KEY`.
pub fn parse_derived_key_response(raw_resp: &[u8; 64]) -> Result<Zeroizing<[u8; 32]>, String> {
    let status = u32::from_le_bytes(
        raw_resp[0..4]
            .try_into()
            .map_err(|_| "invalid key response status header".to_string())?,
    );
    if status != 0 {
        return Err(format!(
            "SNP_GET_DERIVED_KEY returned error status 0x{status:x}"
        ));
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw_resp[32..64]);
    if key.iter().all(|&b| b == 0) {
        return Err("SNP_GET_DERIVED_KEY returned an all-zero key".to_string());
    }
    Ok(key)
}

/// Derives the VCEK + `GUEST_POLICY | MEASUREMENT | TCB_VERSION` sealing key directly from `/dev/sev-guest`.
#[cfg(target_os = "linux")]
pub fn derive_hardware_sealing_key() -> Result<HardwareSealingKey, String> {
    derive_hardware_sealing_key_with_fields(SEALING_FIELD_SELECT)
}

/// Derives the VCEK + `GUEST_POLICY | TCB_VERSION` chip-bound key directly from
/// `/dev/sev-guest` (enforcing the exact same `DEBUG == 0`, `MIGRATE_MA == 0`,
/// `VMPL == 0`, and minimum TCB checks as `derive_hardware_sealing_key`).
/// Must ONLY be used when mixed with an operator-attested wrap secret from the
/// measurement-bound `secrets` vault.
#[cfg(target_os = "linux")]
pub fn derive_hardware_upgrade_wrap_key() -> Result<HardwareSealingKey, String> {
    derive_hardware_sealing_key_with_fields(SEALING_FIELD_SELECT_UPGRADE_WRAP)
}

#[cfg(target_os = "linux")]
fn derive_hardware_sealing_key_with_fields(
    guest_field_select: u64,
) -> Result<HardwareSealingKey, String> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    let path = Path::new("/dev/sev-guest");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|err| format!("failed to open /dev/sev-guest: {err}"))?;

    let mut user_data = [0u8; 64];
    getrandom::fill(&mut user_data)
        .map_err(|err| format!("getrandom failed for SEV-SNP challenge: {err}"))?;

    let report_req = SnpReportReq {
        user_data,
        vmpl: 0,
        rsvd: [0u8; 28],
    };
    let mut report_resp = SnpReportResp { data: [0u8; 4000] };
    let mut report_ioctl = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&report_req as *const SnpReportReq) as u64,
        resp_data: (&mut report_resp as *mut SnpReportResp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: Standard Linux `/dev/sev-guest` `SNP_GET_REPORT` ioctl with properly
    // sized and initialized UAPI buffers held valid on the stack for the duration.
    let rc_report = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            SNP_GET_REPORT as libc::Ioctl,
            &mut report_ioctl as *mut SnpGuestRequestIoctl,
        )
    };
    if rc_report != 0 {
        let err = std::io::Error::last_os_error();
        report_resp.data.zeroize();
        return Err(format!(
            "/dev/sev-guest SNP_GET_REPORT ioctl failed ({err}, exitinfo2=0x{:x})",
            report_ioctl.exitinfo2
        ));
    }

    let report_gen = detect_amd_generation_from_report_resp(&report_resp.data);
    let generation = if report_gen != AmdCpuGeneration::Unknown {
        report_gen
    } else {
        std::fs::read_to_string("/proc/cpuinfo")
            .map(|s| detect_amd_generation_from_cpuinfo(&s))
            .unwrap_or(AmdCpuGeneration::Unknown)
    };
    let (_policy, measurement, _tcb) = parse_report_and_verify_tcb_with_challenge(
        &report_resp.data,
        generation,
        Some(&user_data),
    )?;
    report_resp.data.zeroize();
    let min_tcb_u64 = generation.min_tcb_u64()?;

    let key_req = SnpDerivedKeyReq {
        root_key_select: ROOT_KEY_SELECT_VCEK,
        rsvd: 0,
        guest_field_select,
        vmpl: 0,
        guest_svn: 0,
        tcb_version: min_tcb_u64,
    };
    let mut key_resp = SnpDerivedKeyResp { data: [0u8; 64] };
    let mut key_ioctl = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&key_req as *const SnpDerivedKeyReq) as u64,
        resp_data: (&mut key_resp as *mut SnpDerivedKeyResp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: Standard Linux `/dev/sev-guest` `SNP_GET_DERIVED_KEY` ioctl using
    // kernel-verified `SnpDerivedKeyReq` and `SnpDerivedKeyResp` UAPI buffers.
    let rc_key = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            SNP_GET_DERIVED_KEY as libc::Ioctl,
            &mut key_ioctl as *mut SnpGuestRequestIoctl,
        )
    };
    if rc_key != 0 {
        let err = std::io::Error::last_os_error();
        key_resp.data.zeroize();
        return Err(format!(
            "/dev/sev-guest SNP_GET_DERIVED_KEY ioctl failed ({err}, exitinfo2=0x{:x})",
            key_ioctl.exitinfo2
        ));
    }

    let key_res = parse_derived_key_response(&key_resp.data);
    key_resp.data.zeroize();
    let key = key_res?;

    Ok(HardwareSealingKey { key, measurement })
}

/// Fetches a hardware-signed 1184-byte AMD SEV-SNP attestation report bound to
/// `report_data` from `/dev/sev-guest`, verifying policy, VMPL, TCB floor, and
/// exact `REPORT_DATA` echo before returning `(report_bytes, measurement)`.
pub fn fetch_attestation_report(report_data: &[u8; 64]) -> Result<(Vec<u8>, [u8; 48]), String> {
    fetch_attestation_report_from_dev(std::path::Path::new("/dev/sev-guest"), report_data)
}

#[cfg(target_os = "linux")]
pub fn fetch_attestation_report_from_dev(
    dev_path: &std::path::Path,
    report_data: &[u8; 64],
) -> Result<(Vec<u8>, [u8; 48]), String> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev_path)
        .map_err(|err| format!("failed to open {}: {err}", dev_path.display()))?;

    let report_req = SnpReportReq {
        user_data: *report_data,
        vmpl: 0,
        rsvd: [0u8; 28],
    };
    let mut report_resp = SnpReportResp { data: [0u8; 4000] };
    let mut report_ioctl = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&report_req as *const SnpReportReq) as u64,
        resp_data: (&mut report_resp as *mut SnpReportResp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: Standard Linux `/dev/sev-guest` `SNP_GET_REPORT` ioctl with properly
    // sized and initialized UAPI buffers held valid on the stack for the duration.
    let rc_report = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            SNP_GET_REPORT as libc::Ioctl,
            &mut report_ioctl as *mut SnpGuestRequestIoctl,
        )
    };
    if rc_report != 0 {
        let err = std::io::Error::last_os_error();
        report_resp.data.zeroize();
        return Err(format!(
            "{} SNP_GET_REPORT ioctl failed ({err}, exitinfo2=0x{:x})",
            dev_path.display(),
            report_ioctl.exitinfo2
        ));
    }

    let report_gen = detect_amd_generation_from_report_resp(&report_resp.data);
    let generation = if report_gen != AmdCpuGeneration::Unknown {
        report_gen
    } else {
        std::fs::read_to_string("/proc/cpuinfo")
            .map(|s| detect_amd_generation_from_cpuinfo(&s))
            .unwrap_or(AmdCpuGeneration::Unknown)
    };
    let (_policy, measurement, _tcb) = parse_report_and_verify_tcb_with_challenge(
        &report_resp.data,
        generation,
        Some(report_data),
    )?;
    let raw_report = report_resp.data
        [SEV_SNP_RESP_HEADER_BYTES..SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES]
        .to_vec();
    report_resp.data.zeroize();
    Ok((raw_report, measurement))
}

#[cfg(not(target_os = "linux"))]
pub fn fetch_attestation_report_from_dev(
    _dev_path: &std::path::Path,
    _report_data: &[u8; 64],
) -> Result<(Vec<u8>, [u8; 48]), String> {
    Err("/dev/sev-guest is only available on Linux AMD SEV-SNP guests".to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn derive_hardware_sealing_key() -> Result<HardwareSealingKey, String> {
    Err("/dev/sev-guest is only available on Linux AMD SEV-SNP guests".to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn derive_hardware_upgrade_wrap_key() -> Result<HardwareSealingKey, String> {
    Err("/dev/sev-guest is only available on Linux AMD SEV-SNP guests".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn uapi_struct_layouts_match_linux_sev_guest() {
        assert_eq!(size_of::<SnpGuestRequestIoctl>(), 32);
        assert_eq!(offset_of!(SnpGuestRequestIoctl, req_data), 8);
        assert_eq!(offset_of!(SnpGuestRequestIoctl, resp_data), 16);
        assert_eq!(offset_of!(SnpGuestRequestIoctl, exitinfo2), 24);
        assert_eq!(size_of::<SnpReportReq>(), 96);
        assert_eq!(size_of::<SnpReportResp>(), 4000);
        assert_eq!(size_of::<SnpDerivedKeyReq>(), 32);
        assert_eq!(offset_of!(SnpDerivedKeyReq, guest_field_select), 8);
        assert_eq!(offset_of!(SnpDerivedKeyReq, vmpl), 16);
        assert_eq!(offset_of!(SnpDerivedKeyReq, guest_svn), 20);
        assert_eq!(offset_of!(SnpDerivedKeyReq, tcb_version), 24);
        assert_eq!(size_of::<SnpDerivedKeyResp>(), 64);
        assert_eq!(SEALING_FIELD_SELECT, 0x29);
        assert_eq!(SEALING_FIELD_SELECT_UPGRADE_WRAP, 0x21);
    }

    fn make_fake_report_resp(
        policy: u64,
        measurement: [u8; 48],
        status: u32,
        size: u32,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES];
        buf[0..4].copy_from_slice(&status.to_le_bytes());
        buf[4..8].copy_from_slice(&size.to_le_bytes());
        let rep = &mut buf[SEV_SNP_RESP_HEADER_BYTES..];
        rep[REPORT_POLICY_OFFSET..REPORT_POLICY_OFFSET + 8].copy_from_slice(&policy.to_le_bytes());
        rep[REPORT_MEASUREMENT_OFFSET..REPORT_MEASUREMENT_OFFSET + 48]
            .copy_from_slice(&measurement);
        buf
    }

    #[test]
    fn report_parser_rejects_debug_policy_and_zero_measurement() {
        let meas = [0xABu8; 48];
        let valid = make_fake_report_resp(0x30000, meas, 0, SEV_SNP_REPORT_BYTES as u32);
        let (pol, parsed_meas) = parse_report_policy_and_measurement(&valid).expect("valid report");
        assert_eq!(pol, 0x30000);
        assert_eq!(parsed_meas, meas);

        let debug_rep = make_fake_report_resp(
            0x30000 | POLICY_DEBUG_BIT,
            meas,
            0,
            SEV_SNP_REPORT_BYTES as u32,
        );
        assert!(parse_report_policy_and_measurement(&debug_rep).is_err());

        let zero_meas = make_fake_report_resp(0x30000, [0u8; 48], 0, SEV_SNP_REPORT_BYTES as u32);
        assert!(parse_report_policy_and_measurement(&zero_meas).is_err());

        let bad_status = make_fake_report_resp(0x30000, meas, 0x16, SEV_SNP_REPORT_BYTES as u32);
        assert!(parse_report_policy_and_measurement(&bad_status).is_err());

        let migrate_rep = make_fake_report_resp(
            0x30000 | POLICY_MIGRATE_MA_BIT,
            meas,
            0,
            SEV_SNP_REPORT_BYTES as u32,
        );
        assert!(parse_report_policy_and_measurement(&migrate_rep).is_err());
    }

    #[test]
    fn tcb_floor_rejects_downgraded_microcode_and_accepts_safe_tcb() {
        let meas = [0xCDu8; 48];
        let mut resp = make_fake_report_resp(0x30000, meas, 0, SEV_SNP_REPORT_BYTES as u32);

        // Milan safe TCB: bl=4, tee=0, snp=24, ucode=213
        {
            let rep = &mut resp[SEV_SNP_RESP_HEADER_BYTES..];
            rep[REPORT_REPORTED_TCB_OFFSET] = 4;
            rep[REPORT_REPORTED_TCB_OFFSET + 1] = 0;
            rep[REPORT_REPORTED_TCB_OFFSET + 6] = 24;
            rep[REPORT_REPORTED_TCB_OFFSET + 7] = 213;
        }
        assert!(parse_report_and_verify_tcb(&resp, AmdCpuGeneration::Milan).is_ok());

        // Downgraded ucode (CVE-2024-56161 vulnerable)
        resp[SEV_SNP_RESP_HEADER_BYTES + REPORT_REPORTED_TCB_OFFSET + 7] = 209;
        assert!(parse_report_and_verify_tcb(&resp, AmdCpuGeneration::Milan).is_err());

        // Genoa safe TCB: bl=10, tee=0, snp=24, ucode=84
        {
            let rep = &mut resp[SEV_SNP_RESP_HEADER_BYTES..];
            rep[REPORT_REPORTED_TCB_OFFSET] = 10;
            rep[REPORT_REPORTED_TCB_OFFSET + 6] = 24;
            rep[REPORT_REPORTED_TCB_OFFSET + 7] = 84;
        }
        assert!(parse_report_and_verify_tcb(&resp, AmdCpuGeneration::Genoa).is_ok());
        resp[SEV_SNP_RESP_HEADER_BYTES + REPORT_REPORTED_TCB_OFFSET + 7] = 72;
        assert!(parse_report_and_verify_tcb(&resp, AmdCpuGeneration::Genoa).is_err());

        assert_eq!(
            detect_amd_generation_from_cpuinfo(
                "cpu family\t: 25\nmodel\t\t: 1\nmodel name\t: AMD EPYC 7763"
            ),
            AmdCpuGeneration::Milan
        );
        assert_eq!(
            detect_amd_generation_from_cpuinfo(
                "cpu family\t: 25\nmodel\t\t: 17\nmodel name\t: AMD EPYC 9654"
            ),
            AmdCpuGeneration::Genoa
        );
        assert_eq!(
            detect_amd_generation_from_cpuinfo(
                "cpu family\t: 26\nmodel\t\t: 2\nmodel name\t: AMD EPYC 9755"
            ),
            AmdCpuGeneration::Turin
        );
        // QEMU `-cpu EPYC-v4` virtualizes family 23 / model 1 in /proc/cpuinfo.
        assert_eq!(
            detect_amd_generation_from_cpuinfo(
                "cpu family\t: 23\nmodel\t\t: 1\nmodel name\t: AMD EPYC-v4 Processor"
            ),
            AmdCpuGeneration::Unknown
        );

        // Unknown CPU generation MUST fail closed rather than falling back to a low floor.
        assert!(parse_report_and_verify_tcb(&resp, AmdCpuGeneration::Unknown).is_err());
        assert!(AmdCpuGeneration::Unknown.min_tcb_u64().is_err());

        // Challenge REPORT_DATA mismatch MUST fail closed.
        let nonce = [0x5Au8; 64];
        {
            let rep = &mut resp[SEV_SNP_RESP_HEADER_BYTES..];
            rep[REPORT_REPORTED_TCB_OFFSET] = 10;
            rep[REPORT_REPORTED_TCB_OFFSET + 6] = 24;
            rep[REPORT_REPORTED_TCB_OFFSET + 7] = 84;
            rep[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + 64].copy_from_slice(&nonce);
        }
        assert!(
            parse_report_and_verify_tcb_with_challenge(
                &resp,
                AmdCpuGeneration::Genoa,
                Some(&nonce)
            )
            .is_ok()
        );
        let wrong_nonce = [0xA5u8; 64];
        assert!(
            parse_report_and_verify_tcb_with_challenge(
                &resp,
                AmdCpuGeneration::Genoa,
                Some(&wrong_nonce)
            )
            .is_err()
        );
    }

    #[test]
    fn report_cpuid_and_servury_milan_reported_tcb_pinning() {
        let meas = [0xEFu8; 48];
        let mut resp = make_fake_report_resp(0x30000, meas, 0, SEV_SNP_REPORT_BYTES as u32);
        {
            let rep = &mut resp[SEV_SNP_RESP_HEADER_BYTES..];
            // Report version 5 with physical Milan CPUID (family=25, model=1).
            rep[REPORT_VERSION_OFFSET..REPORT_VERSION_OFFSET + 4]
                .copy_from_slice(&5u32.to_le_bytes());
            rep[REPORT_CPUID_FAM_ID_OFFSET] = 25;
            rep[REPORT_CPUID_MOD_ID_OFFSET] = 1;
            // Servury Blackbox Milan: reported_tcb pinned to snp=23, committed/launch snp=31, ucode=213.
            rep[REPORT_REPORTED_TCB_OFFSET..REPORT_REPORTED_TCB_OFFSET + 8]
                .copy_from_slice(&[4, 0, 0, 0, 0, 0, 23, 213]);
            rep[REPORT_COMMITTED_TCB_OFFSET..REPORT_COMMITTED_TCB_OFFSET + 8]
                .copy_from_slice(&[4, 0, 0, 0, 0, 0, 31, 213]);
            rep[REPORT_LAUNCH_TCB_OFFSET..REPORT_LAUNCH_TCB_OFFSET + 8]
                .copy_from_slice(&[4, 0, 0, 0, 0, 0, 31, 213]);
        }

        let generation = detect_amd_generation_from_report_resp(&resp);
        assert_eq!(generation, AmdCpuGeneration::Milan);
        assert_eq!(
            generation.min_tcb_u64().unwrap(),
            u64::from_le_bytes([4, 0, 0, 0, 0, 0, 23, 213])
        );
        assert!(parse_report_and_verify_tcb(&resp, generation).is_ok());

        // Without patched committed/launch TCB, reported snp=23 MUST still fail closed.
        let mut unpatched = resp.clone();
        unpatched[SEV_SNP_RESP_HEADER_BYTES + REPORT_COMMITTED_TCB_OFFSET + 6] = 23;
        assert!(parse_report_and_verify_tcb(&unpatched, generation).is_err());

        let mut missing_committed = resp.clone();
        missing_committed[SEV_SNP_RESP_HEADER_BYTES + REPORT_COMMITTED_TCB_OFFSET
            ..SEV_SNP_RESP_HEADER_BYTES + REPORT_COMMITTED_TCB_OFFSET + 8]
            .fill(0);
        assert!(parse_report_and_verify_tcb(&missing_committed, generation).is_err());

        // Downgraded microcode MUST still fail even when committed/launch snp=31.
        let mut bad_ucode = resp.clone();
        bad_ucode[SEV_SNP_RESP_HEADER_BYTES + REPORT_REPORTED_TCB_OFFSET + 7] = 209;
        assert!(parse_report_and_verify_tcb(&bad_ucode, generation).is_err());

        // Report version < 3 ignores CPUID bytes and returns Unknown.
        let mut v2 = resp.clone();
        v2[SEV_SNP_RESP_HEADER_BYTES..SEV_SNP_RESP_HEADER_BYTES + 4]
            .copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            detect_amd_generation_from_report_resp(&v2),
            AmdCpuGeneration::Unknown
        );
    }

    #[test]
    fn derived_key_parser_enforces_status_and_nonzero_material() {
        let mut resp = [0u8; 64];
        resp[32..64].copy_from_slice(&[0x42u8; 32]);
        let key = parse_derived_key_response(&resp).expect("valid key");
        assert_eq!(&*key, &[0x42u8; 32]);

        let mut err_resp = resp;
        err_resp[0..4].copy_from_slice(&0x27u32.to_le_bytes());
        assert!(parse_derived_key_response(&err_resp).is_err());

        let zero_resp = [0u8; 64];
        assert!(parse_derived_key_response(&zero_resp).is_err());
    }

    #[test]
    fn smt_disabled_policy_enforces_both_guest_policy_and_platform_info() {
        // Default (not required) permits SMT=1 (e.g. Servury Milan policy 0x30000).
        assert!(check_smt_disabled_policy(0x30000, 1, false).is_ok());
        // Required: rejects guest POLICY.SMT=1 or host PLATFORM_INFO.SMT_EN=1.
        assert!(check_smt_disabled_policy(0x30000, 0, true).is_err());
        assert!(check_smt_disabled_policy(0x20000, 1, true).is_err());
        // Required: accepts SMT=0 on both policy and platform_info.
        assert!(check_smt_disabled_policy(0x20000, 0, true).is_ok());
        // Verify ABI offsets: PLATFORM_INFO is 0x40 (64) and CURRENT_TCB is 0x38 (56).
        assert_eq!(REPORT_PLATFORM_INFO_OFFSET, 0x40);
        assert_eq!(REPORT_CURRENT_TCB_OFFSET, 0x38);
    }

    #[test]
    fn current_tcb_downgrade_is_rejected() {
        let meas = [0xABu8; 48];
        let mut resp = make_fake_report_resp(0x30000, meas, 0, SEV_SNP_REPORT_BYTES as u32);
        {
            let rep = &mut resp[SEV_SNP_RESP_HEADER_BYTES..];
            rep[REPORT_REPORTED_TCB_OFFSET..REPORT_REPORTED_TCB_OFFSET + 8]
                .copy_from_slice(&[4, 0, 0, 0, 0, 0, 24, 213]);
            rep[REPORT_CURRENT_TCB_OFFSET..REPORT_CURRENT_TCB_OFFSET + 8]
                .copy_from_slice(&[4, 0, 0, 0, 0, 0, 24, 209]);
        }
        let err = parse_report_and_verify_tcb(&resp, AmdCpuGeneration::Milan).unwrap_err();
        assert!(
            err.contains("current"),
            "expected current TCB error, got: {err}"
        );
    }
}
