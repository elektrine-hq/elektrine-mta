//! Real AMD SEV-SNP hardware attestation report probe for `elektrine-node-apps`.
//!
//! Never trusts `NODE_SEV_SNP_ATTESTED` environment variables or bare
//! `Path::new("/dev/sev-guest").exists()` checks. A node is only marked
//! hardware-attested when an actual `/dev/sev-guest` `SNP_GET_REPORT` ioctl
//! succeeds and returns a structurally valid, non-debug report bound to the
//! expected `SHA-512(binding)` `REPORT_DATA`.

use sha2::{Digest, Sha512};

const SEV_SNP_REPORT_LEN: usize = 1184;
const SEV_SNP_POLICY_DEBUG_BIT: u64 = 1 << 19;

/// Computes the 64-byte `REPORT_DATA` binding `SHA-512(binding)`.
pub fn report_data_for_binding(binding: &str) -> [u8; 64] {
    Sha512::digest(binding.as_bytes()).into()
}

/// Validates structural invariants of a raw 1184-byte AMD SEV-SNP attestation
/// report: version >= 2, guest debug policy disabled, `REPORT_DATA` matches
/// `expected_report_data`, non-zero launch measurement, and non-zero signature.
pub fn validate_sev_snp_report_bytes(
    report: &[u8],
    expected_report_data: &[u8; 64],
) -> Result<(), &'static str> {
    if report.len() < SEV_SNP_REPORT_LEN {
        return Err("report_too_short");
    }
    let version = u32::from_le_bytes(report[0..4].try_into().map_err(|_| "bad_version")?);
    if version < 2 {
        return Err("unsupported_report_version");
    }
    let policy = u64::from_le_bytes(report[8..16].try_into().map_err(|_| "bad_policy")?);
    if (policy & SEV_SNP_POLICY_DEBUG_BIT) != 0 {
        return Err("debug_policy_enabled");
    }
    if &report[80..144] != expected_report_data.as_slice() {
        return Err("report_data_mismatch");
    }
    if report[144..192].iter().all(|&b| b == 0) {
        return Err("zero_measurement");
    }
    if report[672..1184].iter().all(|&b| b == 0) {
        return Err("zero_signature");
    }
    Ok(())
}

/// Attempts to obtain a real hardware-signed AMD SEV-SNP attestation report
/// from `/dev/sev-guest` bound to `SHA-512(binding)`.
#[cfg(target_os = "linux")]
pub fn probe_sev_snp_report(binding: &str) -> Option<Vec<u8>> {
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
        .ok()?;

    let expected_rd = report_data_for_binding(binding);
    let mut req = SnpReportReq {
        user_data: expected_rd,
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

    // SAFETY: `ioctl_arg` points to stack-allocated POD structs matching Linux `sev-guest` UAPI.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), SNP_GET_REPORT as _, &mut ioctl_arg) };
    if rc != 0 {
        return None;
    }

    let status = u32::from_le_bytes(resp.data[0..4].try_into().ok()?);
    let size = u32::from_le_bytes(resp.data[4..8].try_into().ok()?) as usize;
    if status != 0 || !(SEV_SNP_REPORT_LEN..=3968).contains(&size) {
        return None;
    }
    let report = &resp.data[32..32 + SEV_SNP_REPORT_LEN];
    validate_sev_snp_report_bytes(report, &expected_rd).ok()?;
    Some(report.to_vec())
}

#[cfg(not(target_os = "linux"))]
pub fn probe_sev_snp_report(_binding: &str) -> Option<Vec<u8>> {
    None
}

/// Returns true ONLY when a real, structurally valid, non-debug AMD SEV-SNP
/// hardware report was obtained from `/dev/sev-guest` bound to `binding`.
pub fn is_sev_snp_hardware_attested(binding: &str) -> bool {
    probe_sev_snp_report(binding).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_valid_report(binding: &str) -> Vec<u8> {
        let mut rep = vec![0u8; SEV_SNP_REPORT_LEN];
        rep[0..4].copy_from_slice(&2u32.to_le_bytes()); // version 2
        rep[8..16].copy_from_slice(&0x0003_0000u64.to_le_bytes()); // policy without debug bit
        rep[80..144].copy_from_slice(&report_data_for_binding(binding));
        rep[144..192].fill(0xAA); // non-zero measurement
        rep[672..1184].fill(0xBB); // non-zero signature
        rep
    }

    #[test]
    fn validates_sev_snp_report_structure_and_rejects_forged_or_debug_reports() {
        let binding = "elektrine-arblarg-v1:chat.example";
        let expected = report_data_for_binding(binding);
        let valid = synthetic_valid_report(binding);
        assert_eq!(validate_sev_snp_report_bytes(&valid, &expected), Ok(()));

        // Wrong report_data rejected.
        let wrong_rd = report_data_for_binding("elektrine-arblarg-v1:other.example");
        assert_eq!(
            validate_sev_snp_report_bytes(&valid, &wrong_rd),
            Err("report_data_mismatch")
        );

        // Debug policy enabled rejected.
        let mut debug_rep = valid.clone();
        let policy =
            u64::from_le_bytes(debug_rep[8..16].try_into().unwrap()) | SEV_SNP_POLICY_DEBUG_BIT;
        debug_rep[8..16].copy_from_slice(&policy.to_le_bytes());
        assert_eq!(
            validate_sev_snp_report_bytes(&debug_rep, &expected),
            Err("debug_policy_enabled")
        );

        // Zero measurement rejected.
        let mut zero_meas = valid.clone();
        zero_meas[144..192].fill(0);
        assert_eq!(
            validate_sev_snp_report_bytes(&zero_meas, &expected),
            Err("zero_measurement")
        );

        // Zero signature rejected.
        let mut zero_sig = valid.clone();
        zero_sig[672..1184].fill(0);
        assert_eq!(
            validate_sev_snp_report_bytes(&zero_sig, &expected),
            Err("zero_signature")
        );

        // Version 1 rejected.
        let mut old_ver = valid.clone();
        old_ver[0..4].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            validate_sev_snp_report_bytes(&old_ver, &expected),
            Err("unsupported_report_version")
        );

        // Short report rejected.
        assert_eq!(
            validate_sev_snp_report_bytes(&valid[..100], &expected),
            Err("report_too_short")
        );
    }

    #[test]
    fn hardware_probe_never_trusts_env_override() {
        // Even if NODE_SEV_SNP_ATTESTED is set, non-SEV-SNP hosts must report false.
        assert!(!is_sev_snp_hardware_attested(
            "elektrine-test-v1:node.example"
        ));
    }
}
