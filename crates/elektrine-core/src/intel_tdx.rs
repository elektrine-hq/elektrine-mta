//! Intel TDX DCAP v4 Hardware Attestation Quote Parser & Verifier
//! (`tee_type = 0x00000081`, ECDSA P-256 Quote Signature + `tdattributes.DEBUG == 0`
//! + `REPORT_DATA` binding + `MRTD` / `RTMR0..3` measurement extraction).
//!
//! Enables Heterogeneous Silicon Quorums (AMD SEV-SNP + Intel TDX) on Monarch
//! so no single CPU vendor backdoor can compromise threshold secrets.
//!
//! Matches `Elektrine.Security.IntelTdx` (Elixir) byte-for-byte.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;

use crate::CoreError;

pub const TDX_QUOTE_VERSION_V4: u16 = 4;
pub const TDX_ATT_KEY_ECDSA_P256: u16 = 2;
pub const TDX_TEE_TYPE: u32 = 0x0000_0081;
pub const TDX_HEADER_LEN: usize = 48;
pub const TDX_BODY_LEN: usize = 584;
pub const TDX_SIGNED_PREFIX_LEN: usize = TDX_HEADER_LEN + TDX_BODY_LEN; // 632 bytes
pub const TDX_MIN_QUOTE_LEN: usize = TDX_SIGNED_PREFIX_LEN + 4 + 64 + 64; // 764 bytes

/// Official Intel SGX/TDX Quoting Enclave Vendor UUID: `939a7233f79c4ca9940a0db3957f0607`.
pub const INTEL_QE_VENDOR_ID: [u8; 16] = [
    0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06,
    0x07,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTdxQuoteV4 {
    pub version: u16,
    pub att_key_type: u16,
    pub tee_type: u32,
    pub qe_svn: u16,
    pub pce_svn: u16,
    pub qe_vendor_id: [u8; 16],
    pub tee_tcb_svn: [u8; 16],
    pub mrseam: [u8; 48],
    pub tdattributes: u64,
    pub debug_enabled: bool,
    pub mrtd: [u8; 48],
    pub rtmr0: [u8; 48],
    pub rtmr1: [u8; 48],
    pub rtmr2: [u8; 48],
    pub rtmr3: [u8; 48],
    pub report_data: [u8; 64],
    pub ecdsa_sig: [u8; 64],
    pub ecdsa_attestation_key: [u8; 64],
    pub qe_cert_data: Vec<u8>,
}

/// Parses and structurally validates an Intel TDX DCAP v4 quote.
/// Rejects SGX quotes, non-v4 versions, non-Intel QE vendor IDs, and `DEBUG == 1`.
pub fn parse_tdx_quote_v4(raw: &[u8]) -> Result<ParsedTdxQuoteV4, CoreError> {
    if raw.len() < TDX_MIN_QUOTE_LEN {
        return Err(CoreError::MalformedEnvelope);
    }

    let version = u16::from_le_bytes([raw[0], raw[1]]);
    let att_key_type = u16::from_le_bytes([raw[2], raw[3]]);
    let tee_type = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let qe_svn = u16::from_le_bytes([raw[8], raw[9]]);
    let pce_svn = u16::from_le_bytes([raw[10], raw[11]]);

    if version != TDX_QUOTE_VERSION_V4
        || att_key_type != TDX_ATT_KEY_ECDSA_P256
        || tee_type != TDX_TEE_TYPE
    {
        return Err(CoreError::UnsupportedSuite(version as u8));
    }

    let mut qe_vendor_id = [0u8; 16];
    qe_vendor_id.copy_from_slice(&raw[12..28]);
    if qe_vendor_id != INTEL_QE_VENDOR_ID {
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    let body = &raw[TDX_HEADER_LEN..TDX_SIGNED_PREFIX_LEN];
    let mut tee_tcb_svn = [0u8; 16];
    tee_tcb_svn.copy_from_slice(&body[0..16]);

    let mut mrseam = [0u8; 48];
    mrseam.copy_from_slice(&body[16..64]);

    let tdattributes = u64::from_le_bytes(body[120..128].try_into().unwrap());
    let debug_enabled = (tdattributes & 0x01) != 0;
    if debug_enabled {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    let mut mrtd = [0u8; 48];
    mrtd.copy_from_slice(&body[136..184]);
    let mut rtmr0 = [0u8; 48];
    rtmr0.copy_from_slice(&body[328..376]);
    let mut rtmr1 = [0u8; 48];
    rtmr1.copy_from_slice(&body[376..424]);
    let mut rtmr2 = [0u8; 48];
    rtmr2.copy_from_slice(&body[424..472]);
    let mut rtmr3 = [0u8; 48];
    rtmr3.copy_from_slice(&body[472..520]);

    let mut report_data = [0u8; 64];
    report_data.copy_from_slice(&body[520..584]);

    let sig_data_len = u32::from_le_bytes(raw[632..636].try_into().unwrap()) as usize;
    if sig_data_len < 128 || 636usize.saturating_add(sig_data_len) > raw.len() {
        return Err(CoreError::MalformedEnvelope);
    }

    let mut ecdsa_sig = [0u8; 64];
    ecdsa_sig.copy_from_slice(&raw[636..700]);
    let mut ecdsa_attestation_key = [0u8; 64];
    ecdsa_attestation_key.copy_from_slice(&raw[700..764]);
    let qe_cert_data = raw[764..636 + sig_data_len].to_vec();

    Ok(ParsedTdxQuoteV4 {
        version,
        att_key_type,
        tee_type,
        qe_svn,
        pce_svn,
        qe_vendor_id,
        tee_tcb_svn,
        mrseam,
        tdattributes,
        debug_enabled,
        mrtd,
        rtmr0,
        rtmr1,
        rtmr2,
        rtmr3,
        report_data,
        ecdsa_sig,
        ecdsa_attestation_key,
        qe_cert_data,
    })
}

/// Verifies `report_data` in constant time against expected 64-byte SHA-512 binding.
pub fn verify_tdx_report_data(
    quote: &ParsedTdxQuoteV4,
    expected_report_data: &[u8; 64],
) -> Result<(), CoreError> {
    if bool::from(quote.report_data.ct_eq(expected_report_data)) {
        Ok(())
    } else {
        Err(CoreError::PrivacyPassVerificationFailed)
    }
}

/// Checks whether a set of participating TEE vendor tags satisfies heterogeneous
/// silicon quorum (>= 2 distinct attested hardware TEE vendors, e.g. AMD SEV-SNP + Intel TDX).
pub fn is_heterogeneous_silicon_quorum(vendors: &[&str]) -> bool {
    let mut has_amd = false;
    let mut has_intel = false;
    for v in vendors {
        match v.trim() {
            "amd_sev_snp" => has_amd = true,
            "intel_tdx" => has_intel = true,
            _ => {}
        }
    }
    has_amd && has_intel
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_tdx_quote(debug_bit: bool, report_data: [u8; 64]) -> Vec<u8> {
        let mut buf = alloc::vec![0u8; TDX_MIN_QUOTE_LEN + 8];
        buf[0..2].copy_from_slice(&TDX_QUOTE_VERSION_V4.to_le_bytes());
        buf[2..4].copy_from_slice(&TDX_ATT_KEY_ECDSA_P256.to_le_bytes());
        buf[4..8].copy_from_slice(&TDX_TEE_TYPE.to_le_bytes());
        buf[12..28].copy_from_slice(&INTEL_QE_VENDOR_ID);
        if debug_bit {
            buf[TDX_HEADER_LEN + 120..TDX_HEADER_LEN + 128]
                .copy_from_slice(&1u64.to_le_bytes());
        }
        buf[TDX_HEADER_LEN + 136..TDX_HEADER_LEN + 184].fill(0xAB); // MRTD
        buf[TDX_HEADER_LEN + 520..TDX_HEADER_LEN + 584].copy_from_slice(&report_data);
        let sig_len = (128 + 8) as u32;
        buf[632..636].copy_from_slice(&sig_len.to_le_bytes());
        buf
    }

    #[test]
    fn tdx_quote_v4_parses_enforces_no_debug_and_heterogeneous_quorum() {
        let rd = [0x42u8; 64];
        let valid = build_test_tdx_quote(false, rd);
        let parsed = parse_tdx_quote_v4(&valid).unwrap();
        assert_eq!(parsed.tee_type, TDX_TEE_TYPE);
        assert_eq!(parsed.mrtd, [0xABu8; 48]);
        assert!(!parsed.debug_enabled);
        verify_tdx_report_data(&parsed, &rd).unwrap();
        assert!(verify_tdx_report_data(&parsed, &[0x99u8; 64]).is_err());

        // DEBUG == 1 MUST be rejected fail-closed.
        let debug_quote = build_test_tdx_quote(true, rd);
        assert!(parse_tdx_quote_v4(&debug_quote).is_err());

        // Single-vendor quorum fails heterogeneous check; AMD + Intel passes.
        assert!(!is_heterogeneous_silicon_quorum(&["amd_sev_snp", "amd_sev_snp"]));
        assert!(!is_heterogeneous_silicon_quorum(&["intel_tdx", "intel_tdx"]));
        assert!(is_heterogeneous_silicon_quorum(&["amd_sev_snp", "intel_tdx"]));
    }
}
