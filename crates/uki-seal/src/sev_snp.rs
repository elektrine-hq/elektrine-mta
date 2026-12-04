use zeroize::{Zeroize, Zeroizing};

pub const SNP_GET_REPORT: u64 = 0xC020_5300;
pub const SNP_GET_DERIVED_KEY: u64 = 0xC020_5301;

pub const ROOT_KEY_SELECT_VCEK: u32 = 0;
pub const GUEST_FIELD_GUEST_POLICY: u64 = 1 << 0;
pub const GUEST_FIELD_MEASUREMENT: u64 = 1 << 3;
pub const SEALING_FIELD_SELECT: u64 = GUEST_FIELD_GUEST_POLICY | GUEST_FIELD_MEASUREMENT;
pub const POLICY_DEBUG_BIT: u64 = 1 << 19;

pub const SEV_SNP_REPORT_BYTES: usize = 1184;
pub const SEV_SNP_RESP_HEADER_BYTES: usize = 32;

const REPORT_POLICY_OFFSET: usize = 8;
const REPORT_MEASUREMENT_OFFSET: usize = 144;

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
/// closed if status is non-zero, size is invalid, `POLICY.DEBUG != 0`, or the
/// launch measurement is all zeros.
pub fn parse_report_policy_and_measurement(raw_resp: &[u8]) -> Result<(u64, [u8; 48]), String> {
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
    let policy = u64::from_le_bytes(
        report[REPORT_POLICY_OFFSET..REPORT_POLICY_OFFSET + 8]
            .try_into()
            .map_err(|_| "invalid report policy slice".to_string())?,
    );
    if (policy & POLICY_DEBUG_BIT) != 0 {
        return Err("refusing SEV-SNP key derivation: guest POLICY.DEBUG bit is set".to_string());
    }

    let mut measurement = [0u8; 48];
    measurement.copy_from_slice(&report[REPORT_MEASUREMENT_OFFSET..REPORT_MEASUREMENT_OFFSET + 48]);
    if measurement.iter().all(|&b| b == 0) {
        return Err("refusing SEV-SNP key derivation: launch measurement is all zeros".to_string());
    }

    Ok((policy, measurement))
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

/// Derives the VCEK + `GUEST_POLICY | MEASUREMENT` sealing key directly from `/dev/sev-guest`.
#[cfg(target_os = "linux")]
pub fn derive_hardware_sealing_key() -> Result<HardwareSealingKey, String> {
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

    let (_policy, measurement) = parse_report_policy_and_measurement(&report_resp.data)?;
    report_resp.data.zeroize();

    let key_req = SnpDerivedKeyReq {
        root_key_select: ROOT_KEY_SELECT_VCEK,
        rsvd: 0,
        guest_field_select: SEALING_FIELD_SELECT,
        vmpl: 0,
        guest_svn: 0,
        tcb_version: 0,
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

#[cfg(not(target_os = "linux"))]
pub fn derive_hardware_sealing_key() -> Result<HardwareSealingKey, String> {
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
        assert_eq!(SEALING_FIELD_SELECT, 0x09);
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
}
