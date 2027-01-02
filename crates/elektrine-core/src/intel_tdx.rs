//! Intel TDX DCAP v4 Hardware Attestation Quote Parser & Full Cryptographic Verifier
//! (`tee_type = 0x00000081`, ECDSA P-256 Quote Signature + QE Report & Auth Data Binding
//! + PCK X.509 v3 Certificate Chain to Pinned Intel SGX Root CA + `tdattributes.DEBUG == 0`
//! + `REPORT_DATA` binding + mandatory pinned `MRTD` measurement enforcement).
//!
//! Enables Heterogeneous Silicon Quorums (AMD SEV-SNP + Intel TDX) on Monarch
//! so no single CPU vendor backdoor can compromise threshold secrets.
//!
//! Pure `no_std` + `alloc` implementation using NIST P-256 (`split_mx_ecdsa`)
//! and strict ASN.1 DER X.509 v3 validation.

use alloc::string::String;
use alloc::vec::Vec;
use data_encoding::{BASE64, HEXLOWER};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::CoreError;
use crate::split_mx_ecdsa::{P256Point, verify_p256_ecdsa_hash};

pub const TDX_QUOTE_VERSION_V4: u16 = 4;
pub const TDX_ATT_KEY_ECDSA_P256: u16 = 2;
pub const TDX_TEE_TYPE: u32 = 0x0000_0081;
pub const TDX_HEADER_LEN: usize = 48;
pub const TDX_BODY_LEN: usize = 584;
pub const TDX_SIGNED_PREFIX_LEN: usize = TDX_HEADER_LEN + TDX_BODY_LEN; // 632 bytes
pub const TDX_MIN_QUOTE_LEN: usize = TDX_SIGNED_PREFIX_LEN + 4 + 64 + 64; // 764 bytes

pub const TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN: u16 = 5;
pub const TDX_CERT_DATA_TYPE_QE_REPORT_CERT_DATA: u16 = 6;
pub const TDX_QE_REPORT_BODY_LEN: usize = 384;
pub const TDX_QE_REPORT_DATA_OFFSET: usize = 320;
const MAX_QE_AUTH_DATA_LEN: usize = 64 * 1024;
const MAX_PCK_CHAIN_CERTS: usize = 5;

/// Official Intel SGX/TDX Quoting Enclave Vendor UUID: `939a7233f79c4ca9940a0db3957f0607`.
pub const INTEL_QE_VENDOR_ID: [u8; 16] = [
    0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06,
    0x07,
];

/// Official Intel TDX Quoting Enclave (TD_QE) MRSIGNER SHA-256 measurement:
/// `8c4f5775d796503e96137f77c68a829a0056ac8ded70140b081b094490c57bff`.
pub const INTEL_TDQE_MRSIGNER: [u8; 32] = [
    0x8c, 0x4f, 0x57, 0x75, 0xd7, 0x96, 0x50, 0x3e, 0x96, 0x13, 0x7f, 0x77, 0xc6, 0x8a, 0x82,
    0x9a, 0x00, 0x56, 0xac, 0x8d, 0xed, 0x70, 0x14, 0x0b, 0x08, 0x1b, 0x09, 0x44, 0x90, 0xc5,
    0x7b, 0xff,
];

/// Official Intel TDX Quoting Enclave ISV Product ID (`TD_QE` = 2).
pub const INTEL_TDQE_ISVPRODID: u16 = 2;

/// Minimum accepted Intel TD_QE ISVSVN by default.
pub const DEFAULT_MIN_TDQE_ISVSVN: u16 = 1;

// Intel TDX tdattributes forbidden flags:
// bit 0 = DEBUG, bit 29 = MIGRATABLE, bit 63 = PERFMON.
pub const TD_ATTR_DEBUG: u64 = 1u64 << 0;
pub const TD_ATTR_MIGRATABLE: u64 = 1u64 << 29;
pub const TD_ATTR_PERFMON: u64 = 1u64 << 63;

// Intel SGX sgx_report_body_t field offsets (384 bytes total).
const QE_MISCSELECT_OFFSET: usize = 16;
const QE_ATTRIBUTES_OFFSET: usize = 48;
const QE_RESERVED2_OFFSET: usize = 96;
const QE_MRSIGNER_OFFSET: usize = 128;
const QE_ISVPRODID_OFFSET: usize = 256;
const QE_ISVSVN_OFFSET: usize = 258;
const SGX_ATTR_FLAG_DEBUG: u64 = 0x02;

/// SHA-256 fingerprint (lowercase hex) of Intel's official SGX/TDX Provisioning
/// Certification Root CA DER certificate (`CN=Intel SGX Root CA`, valid 2018-2049).
pub const INTEL_SGX_ROOT_CA_SHA256_HEX: &str =
    "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3";

/// Official Intel SGX/TDX Provisioning Certification Root CA certificate (PEM).
/// Published at `https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem`.
pub const INTEL_SGX_ROOT_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIICjzCCAjSgAwIBAgIUImUM1lqdNInzg7SVUr9QGzknBqwwCgYIKoZIzj0EAwIw\n\
aDEaMBgGA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENv\n\
cnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJ\n\
BgNVBAYTAlVTMB4XDTE4MDUyMTEwNDUxMFoXDTQ5MTIzMTIzNTk1OVowaDEaMBgG\n\
A1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENvcnBvcmF0\n\
aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYT\n\
AlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC6nEwMDIYZOj/iPWsCzaEKi7\n\
1OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlKOB\n\
uzCBuDAfBgNVHSMEGDAWgBQiZQzWWp00ifODtJVSv1AbOScGrDBSBgNVHR8ESzBJ\n\
MEegRaBDhkFodHRwczovL2NlcnRpZmljYXRlcy50cnVzdGVkc2VydmljZXMuaW50\n\
ZWwuY29tL0ludGVsU0dYUm9vdENBLmRlcjAdBgNVHQ4EFgQUImUM1lqdNInzg7SV\n\
Ur9QGzknBqwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwCgYI\n\
KoZIzj0EAwIDSQAwRgIhAOW/5QkR+S9CiSDcNoowLuPRLsWGf/Yi7GSX94BgwTwg\n\
AiEA4J0lrHoMs+Xo5o/sX6O9QWxHRAvZUGOdRQ7cvqRXaqI=\n\
-----END CERTIFICATE-----\n";

// Standard ASN.1 OID encodings (value bytes without 0x06 tag/length).
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];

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
    pub mrsignerseam: [u8; 48],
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

/// Parsed Intel DCAP v4 Certification Data (Type 6 QE Report Certification Data
/// containing nested Type 5 PCK X.509 PEM certificate chain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTdxQeCertData {
    pub qe_report_body: [u8; TDX_QE_REPORT_BODY_LEN],
    pub qe_report_sig: [u8; 64],
    pub qe_auth_data: Vec<u8>,
    pub pck_cert_chain_pem: Vec<u8>,
    pub pck_cert_chain_der: Vec<Vec<u8>>,
}

/// Parsed SGX Quoting Enclave identity fields from `qe_report_body`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTdxQeIdentity {
    pub miscselect: u32,
    pub attributes_flags: u64,
    pub attributes_xfrm: u64,
    pub mrsigner: [u8; 32],
    pub isvprodid: u16,
    pub isvsvn: u16,
}

/// Options for full cryptographic Intel TDX DCAP v4 verification.
#[derive(Clone, Debug)]
pub struct TdxVerifyOptions<'a> {
    /// Non-empty set of pinned 48-byte `MRTD` measurements (fails closed when empty).
    pub pinned_mrtds: &'a [[u8; 48]],
    /// Optional current Unix epoch seconds to enforce X.509 `notBefore`/`notAfter`.
    pub now_unix: Option<u64>,
    /// Optional override root CA DER certificate (used for synthetic PKI tests).
    /// When `None`, verifies against the pinned official `INTEL_SGX_ROOT_CA_PEM`.
    pub custom_root_ca_der: Option<&'a [u8]>,
    /// Optional expected 32-byte TDQE `MRSIGNER`. Defaults to `INTEL_TDQE_MRSIGNER` when `None`.
    pub expected_qe_mrsigner: Option<&'a [u8; 32]>,
    /// Minimum required TDQE `ISVSVN` (values < 1 default to `DEFAULT_MIN_TDQE_ISVSVN`).
    pub min_tdqe_isvsvn: u16,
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

    let mut mrsignerseam = [0u8; 48];
    mrsignerseam.copy_from_slice(&body[64..112]);
    if !bool::from(mrsignerseam.ct_eq(&[0u8; 48])) {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    let tdattributes = u64::from_le_bytes(body[120..128].try_into().unwrap());
    let debug_enabled = (tdattributes & TD_ATTR_DEBUG) != 0;
    if debug_enabled
        || (tdattributes & TD_ATTR_MIGRATABLE) != 0
        || (tdattributes & TD_ATTR_PERFMON) != 0
    {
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
        mrsignerseam,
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

/// Parses Intel DCAP v4 Certification Data Type 6 (`qe_report_body` [384B],
/// `qe_report_sig` [64B], `qe_auth_data`, and nested Cert Data Type 5 PCK
/// X.509 PEM certificate chain). Rejects trailing bytes and non-Type-6/5 data.
pub fn parse_tdx_qe_cert_data(qe_cert_data: &[u8]) -> Result<ParsedTdxQeCertData, CoreError> {
    if qe_cert_data.len() < 6 {
        return Err(CoreError::MalformedEnvelope);
    }
    let cert_type = u16::from_le_bytes([qe_cert_data[0], qe_cert_data[1]]);
    let cert_size = u32::from_le_bytes([
        qe_cert_data[2],
        qe_cert_data[3],
        qe_cert_data[4],
        qe_cert_data[5],
    ]) as usize;
    if cert_type != TDX_CERT_DATA_TYPE_QE_REPORT_CERT_DATA {
        return Err(CoreError::UnsupportedSuite(cert_type as u8));
    }
    if 6usize.checked_add(cert_size) != Some(qe_cert_data.len()) {
        return Err(CoreError::MalformedEnvelope);
    }

    let body = &qe_cert_data[6..];
    let min_body = TDX_QE_REPORT_BODY_LEN + 64 + 2 + 6;
    if body.len() < min_body {
        return Err(CoreError::MalformedEnvelope);
    }

    let mut qe_report_body = [0u8; TDX_QE_REPORT_BODY_LEN];
    qe_report_body.copy_from_slice(&body[..TDX_QE_REPORT_BODY_LEN]);

    let sig_start = TDX_QE_REPORT_BODY_LEN;
    let sig_end = sig_start + 64;
    let mut qe_report_sig = [0u8; 64];
    qe_report_sig.copy_from_slice(&body[sig_start..sig_end]);

    let auth_len = u16::from_le_bytes([body[sig_end], body[sig_end + 1]]) as usize;
    if auth_len > MAX_QE_AUTH_DATA_LEN {
        return Err(CoreError::MalformedEnvelope);
    }
    let auth_start = sig_end + 2;
    let auth_end = auth_start
        .checked_add(auth_len)
        .ok_or(CoreError::MalformedEnvelope)?;
    if auth_end.checked_add(6).is_none_or(|n| n > body.len()) {
        return Err(CoreError::MalformedEnvelope);
    }
    let qe_auth_data = body[auth_start..auth_end].to_vec();

    let pck_hdr = &body[auth_end..];
    let pck_type = u16::from_le_bytes([pck_hdr[0], pck_hdr[1]]);
    let pck_size = u32::from_le_bytes([pck_hdr[2], pck_hdr[3], pck_hdr[4], pck_hdr[5]]) as usize;
    if pck_type != TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN {
        return Err(CoreError::UnsupportedSuite(pck_type as u8));
    }
    if 6usize.checked_add(pck_size) != Some(pck_hdr.len()) {
        return Err(CoreError::MalformedEnvelope);
    }

    let pck_cert_chain_pem = pck_hdr[6..].to_vec();
    let pck_cert_chain_der = parse_pem_cert_chain(&pck_cert_chain_pem)?;
    if !(2..=3).contains(&pck_cert_chain_der.len()) {
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    Ok(ParsedTdxQeCertData {
        qe_report_body,
        qe_report_sig,
        qe_auth_data,
        pck_cert_chain_pem,
        pck_cert_chain_der,
    })
}

/// Verifies in constant time that the QE Report cryptographically binds the
/// quote's attestation key and QE authentication data:
/// `SHA-256(att_pubkey || qe_auth_data) == qe_report_body[320..352]`
/// and `qe_report_body[352..384] == [0u8; 32]`.
pub fn verify_qe_binding(
    att_pubkey: &[u8; 64],
    qe_cert: &ParsedTdxQeCertData,
) -> Result<(), CoreError> {
    let mut hasher = Sha256::new();
    hasher.update(att_pubkey);
    hasher.update(&qe_cert.qe_auth_data);
    let expected: [u8; 32] = hasher.finalize().into();

    let actual_hash = &qe_cert.qe_report_body[TDX_QE_REPORT_DATA_OFFSET..TDX_QE_REPORT_DATA_OFFSET + 32];
    let trailing_zeros = &qe_cert.qe_report_body[TDX_QE_REPORT_DATA_OFFSET + 32..TDX_QE_REPORT_DATA_OFFSET + 64];
    let hash_ok = actual_hash.ct_eq(&expected);
    let zero_ok = trailing_zeros.ct_eq(&[0u8; 32]);
    if bool::from(hash_ok & zero_ok) {
        Ok(())
    } else {
        Err(CoreError::PrivacyPassVerificationFailed)
    }
}

/// Parses and strictly validates the SGX Quoting Enclave identity embedded in
/// the 384-byte `qe_report_body`:
/// - `miscselect` (`[16..20]`) == 0 and `reserved2[96..100]` == 0
/// - `attributes.flags` (`[48..56]`): `DEBUG` bit (`0x02`) == 0
/// - `mrsigner` (`[128..160]`): constant-time exact match against `expected_mrsigner`
/// - `isvprodid` (`[256..258]`): exact match against `INTEL_TDQE_ISVPRODID` (2)
/// - `isvsvn` (`[258..260]`): `>= max(min_isvsvn, 1)`
pub fn verify_qe_identity(
    qe_report_body: &[u8; TDX_QE_REPORT_BODY_LEN],
    expected_mrsigner: &[u8; 32],
    min_isvsvn: u16,
) -> Result<ParsedTdxQeIdentity, CoreError> {
    let miscselect = u32::from_le_bytes(
        qe_report_body[QE_MISCSELECT_OFFSET..QE_MISCSELECT_OFFSET + 4]
            .try_into()
            .unwrap(),
    );
    let reserved2_head = u32::from_le_bytes(
        qe_report_body[QE_RESERVED2_OFFSET..QE_RESERVED2_OFFSET + 4]
            .try_into()
            .unwrap(),
    );
    if miscselect != 0 || reserved2_head != 0 {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    let attributes_flags = u64::from_le_bytes(
        qe_report_body[QE_ATTRIBUTES_OFFSET..QE_ATTRIBUTES_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    let attributes_xfrm = u64::from_le_bytes(
        qe_report_body[QE_ATTRIBUTES_OFFSET + 8..QE_ATTRIBUTES_OFFSET + 16]
            .try_into()
            .unwrap(),
    );
    if (attributes_flags & SGX_ATTR_FLAG_DEBUG) != 0 {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    let mut mrsigner = [0u8; 32];
    mrsigner.copy_from_slice(&qe_report_body[QE_MRSIGNER_OFFSET..QE_MRSIGNER_OFFSET + 32]);
    if !bool::from(mrsigner.ct_eq(expected_mrsigner)) {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    let isvprodid = u16::from_le_bytes(
        qe_report_body[QE_ISVPRODID_OFFSET..QE_ISVPRODID_OFFSET + 2]
            .try_into()
            .unwrap(),
    );
    if isvprodid != INTEL_TDQE_ISVPRODID {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    let isvsvn = u16::from_le_bytes(
        qe_report_body[QE_ISVSVN_OFFSET..QE_ISVSVN_OFFSET + 2]
            .try_into()
            .unwrap(),
    );
    let effective_min_svn = min_isvsvn.max(DEFAULT_MIN_TDQE_ISVSVN);
    if isvsvn < effective_min_svn {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    Ok(ParsedTdxQeIdentity {
        miscselect,
        attributes_flags,
        attributes_xfrm,
        mrsigner,
        isvprodid,
        isvsvn,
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

/// Performs full cryptographic Intel TDX DCAP v4 quote verification:
/// 1. `parse_tdx_quote_v4` (`version == 4`, `att_key_type == 2`, `tee_type == 0x81`,
///    `INTEL_QE_VENDOR_ID`, `tdattributes.DEBUG == 0`).
/// 2. Non-empty `pinned_mrtds` check (fails closed if empty or unpinned) and
///    constant-time 64-byte `report_data` match.
/// 3. Parses Cert Data Type 6 (`qe_report_body`, `qe_report_sig`, `qe_auth_data`,
///    Type 5 PCK X.509 PEM chain) and verifies `SHA-256(att_pubkey || qe_auth_data)
///    == qe_report_body[320..352]` in constant time.
/// 4. Verifies ECDSA P-256 `ecdsa_sig` over the 632-byte quote prefix using `att_pubkey`.
/// 5. Verifies the X.509 v3 P-256 chain (`PCK leaf -> Intermediate CA -> pinned Intel SGX Root CA`).
/// 6. Verifies ECDSA P-256 `qe_report_sig` over the 384-byte `qe_report_body` using the
///    verified leaf PCK certificate public key.
pub fn verify_tdx_quote_v4_full(
    raw: &[u8],
    expected_report_data: &[u8; 64],
    opts: &TdxVerifyOptions<'_>,
) -> Result<ParsedTdxQuoteV4, CoreError> {
    if opts.pinned_mrtds.is_empty() {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    let parsed = parse_tdx_quote_v4(raw)?;
    verify_tdx_report_data(&parsed, expected_report_data)?;

    let mut mrtd_matched = subtle::Choice::from(0u8);
    for pinned in opts.pinned_mrtds {
        mrtd_matched |= parsed.mrtd.ct_eq(pinned);
    }
    if !bool::from(mrtd_matched) {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    let qe_cert = parse_tdx_qe_cert_data(&parsed.qe_cert_data)?;
    let expected_qe_mrsigner = opts.expected_qe_mrsigner.unwrap_or(&INTEL_TDQE_MRSIGNER);
    verify_qe_identity(
        &qe_cert.qe_report_body,
        expected_qe_mrsigner,
        opts.min_tdqe_isvsvn,
    )?;
    verify_qe_binding(&parsed.ecdsa_attestation_key, &qe_cert)?;

    // Verify P-256 quote signature over the 632-byte signed prefix using att_pubkey.
    let mut att_uncompressed = [0u8; 65];
    att_uncompressed[0] = 0x04;
    att_uncompressed[1..65].copy_from_slice(&parsed.ecdsa_attestation_key);
    let prefix_hash: [u8; 32] = Sha256::digest(&raw[..TDX_SIGNED_PREFIX_LEN]).into();
    let quote_r: [u8; 32] = parsed.ecdsa_sig[..32].try_into().unwrap();
    let quote_s: [u8; 32] = parsed.ecdsa_sig[32..64].try_into().unwrap();
    verify_p256_ecdsa_hash(&att_uncompressed, &prefix_hash, &quote_r, &quote_s)?;

    // Resolve and verify the pinned root CA certificate and full PCK chain.
    let default_root_der;
    let root_ca_der: &[u8] = match opts.custom_root_ca_der {
        Some(custom) => custom,
        None => {
            default_root_der = decode_pinned_intel_sgx_root_ca_der()?;
            &default_root_der
        }
    };
    let leaf_pck_pubkey =
        verify_pck_cert_chain(&qe_cert.pck_cert_chain_der, root_ca_der, opts.now_unix)?;

    // Verify P-256 QE Report signature over the 384-byte qe_report_body using leaf PCK key.
    let qe_report_hash: [u8; 32] = Sha256::digest(qe_cert.qe_report_body).into();
    let qe_r: [u8; 32] = qe_cert.qe_report_sig[..32].try_into().unwrap();
    let qe_s: [u8; 32] = qe_cert.qe_report_sig[32..64].try_into().unwrap();
    verify_p256_ecdsa_hash(&leaf_pck_pubkey, &qe_report_hash, &qe_r, &qe_s)?;

    Ok(parsed)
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

/// Decodes the embedded official Intel SGX Root CA PEM and verifies its SHA-256
/// fingerprint against `INTEL_SGX_ROOT_CA_SHA256_HEX`.
pub fn decode_pinned_intel_sgx_root_ca_der() -> Result<Vec<u8>, CoreError> {
    let certs = parse_pem_cert_chain(INTEL_SGX_ROOT_CA_PEM.as_bytes())?;
    if certs.len() != 1 {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    let der = certs.into_iter().next().unwrap();
    let fp = HEXLOWER.encode(&Sha256::digest(&der));
    if !bool::from(fp.as_bytes().ct_eq(INTEL_SGX_ROOT_CA_SHA256_HEX.as_bytes())) {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    Ok(der)
}

// ---------------------------------------------------------------------------
// Strict Pure-Rust `no_std` PEM & ASN.1 DER X.509 v3 P-256 Chain Verifier
// ---------------------------------------------------------------------------

fn parse_pem_cert_chain(pem: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let text = core::str::from_utf8(pem).map_err(|_| CoreError::MalformedEnvelope)?;
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64_buf = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line == BEGIN {
            if in_block {
                return Err(CoreError::MalformedEnvelope);
            }
            in_block = true;
            b64_buf.clear();
        } else if line == END {
            if !in_block || b64_buf.is_empty() {
                return Err(CoreError::MalformedEnvelope);
            }
            if certs.len() >= MAX_PCK_CHAIN_CERTS {
                return Err(CoreError::MalformedEnvelope);
            }
            let der = BASE64
                .decode(b64_buf.as_bytes())
                .map_err(|_| CoreError::MalformedEnvelope)?;
            certs.push(der);
            b64_buf.clear();
            in_block = false;
        } else if in_block {
            if !line.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(CoreError::MalformedEnvelope);
            }
            b64_buf.push_str(line);
        } else {
            // Reject unexpected trailing or leading garbage outside PEM blocks.
            return Err(CoreError::MalformedEnvelope);
        }
    }

    if in_block || certs.is_empty() {
        return Err(CoreError::MalformedEnvelope);
    }
    Ok(certs)
}

#[allow(clippy::type_complexity)]
fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8], &[u8]), CoreError> {
    if input.len() < 2 {
        return Err(CoreError::MalformedEnvelope);
    }
    let tag = input[0];
    if (tag & 0x1F) == 0x1F {
        return Err(CoreError::MalformedEnvelope);
    }
    let len_byte = input[1];
    let (header_len, value_len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else if len_byte == 0x80 {
        return Err(CoreError::MalformedEnvelope);
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(CoreError::MalformedEnvelope);
        }
        if input[2] == 0x00 {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return Err(CoreError::MalformedEnvelope);
        }
        (2 + num_octets, len)
    };
    let end = header_len
        .checked_add(value_len)
        .ok_or(CoreError::MalformedEnvelope)?;
    if end > input.len() {
        return Err(CoreError::MalformedEnvelope);
    }
    Ok((tag, &input[..end], &input[header_len..end], &input[end..]))
}

fn parse_der_ecdsa_sig(sig_der: &[u8]) -> Result<([u8; 32], [u8; 32]), CoreError> {
    let (seq_tag, _, seq_body, tail) = parse_der_tlv(sig_der)?;
    if seq_tag != 0x30 || !tail.is_empty() {
        return Err(CoreError::MalformedEnvelope);
    }
    let (r_tag, _, r_val, rest) = parse_der_tlv(seq_body)?;
    let (s_tag, _, s_val, rest) = parse_der_tlv(rest)?;
    if r_tag != 0x02 || s_tag != 0x02 || !rest.is_empty() {
        return Err(CoreError::MalformedEnvelope);
    }
    let r = parse_der_positive_u256(r_val)?;
    let s = parse_der_positive_u256(s_val)?;
    Ok((r, s))
}

fn parse_der_positive_u256(val: &[u8]) -> Result<[u8; 32], CoreError> {
    if val.is_empty() {
        return Err(CoreError::MalformedEnvelope);
    }
    // Reject negative DER integers.
    if (val[0] & 0x80) != 0 {
        return Err(CoreError::MalformedEnvelope);
    }
    // Enforce minimal canonical DER integer encoding.
    let stripped = if val[0] == 0x00 {
        if val.len() == 1 || (val[1] & 0x80) == 0 {
            return Err(CoreError::MalformedEnvelope);
        }
        &val[1..]
    } else {
        val
    };
    if stripped.is_empty() || stripped.len() > 32 {
        return Err(CoreError::MalformedEnvelope);
    }
    let mut out = [0u8; 32];
    out[32 - stripped.len()..].copy_from_slice(stripped);
    Ok(out)
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<u32, CoreError> {
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(CoreError::MalformedEnvelope);
        }
        val = val * 10 + (b - b'0') as u32;
    }
    Ok(val)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a validated UTC calendar timestamp to Unix epoch seconds (Howard Hinnant algorithm).
fn civil_to_unix_secs(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<u64, CoreError> {
    if !(1..=12).contains(&month) {
        return Err(CoreError::MalformedEnvelope);
    }
    let max_d = days_in_month(year, month);
    if day == 0 || day > max_d || hour > 23 || minute > 59 || second > 59 {
        return Err(CoreError::MalformedEnvelope);
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + (doe as i64) - 719_468;
    if days_since_epoch < 0 {
        return Err(CoreError::MalformedEnvelope);
    }
    let secs = (days_since_epoch as u64)
        .checked_mul(86_400)
        .and_then(|s| s.checked_add((hour as u64) * 3600 + (minute as u64) * 60 + (second as u64)))
        .ok_or(CoreError::MalformedEnvelope)?;
    Ok(secs)
}

fn parse_x509_time_unix(tag: u8, val: &[u8]) -> Result<u64, CoreError> {
    match tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 => {
            if val.len() != 13 || val[12] != b'Z' {
                return Err(CoreError::MalformedEnvelope);
            }
            let yy = parse_ascii_digits(&val[0..2])? as i64;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = parse_ascii_digits(&val[2..4])?;
            let day = parse_ascii_digits(&val[4..6])?;
            let hour = parse_ascii_digits(&val[6..8])?;
            let minute = parse_ascii_digits(&val[8..10])?;
            let second = parse_ascii_digits(&val[10..12])?;
            civil_to_unix_secs(year, month, day, hour, minute, second)
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            if val.len() != 15 || val[14] != b'Z' {
                return Err(CoreError::MalformedEnvelope);
            }
            let year = parse_ascii_digits(&val[0..4])? as i64;
            let month = parse_ascii_digits(&val[4..6])?;
            let day = parse_ascii_digits(&val[6..8])?;
            let hour = parse_ascii_digits(&val[8..10])?;
            let minute = parse_ascii_digits(&val[10..12])?;
            let second = parse_ascii_digits(&val[12..14])?;
            civil_to_unix_secs(year, month, day, hour, minute, second)
        }
        _ => Err(CoreError::MalformedEnvelope),
    }
}

fn verify_ecdsa_sha256_alg_id(alg_body: &[u8]) -> Result<(), CoreError> {
    let (oid_tag, _, oid_val, rest) = parse_der_tlv(alg_body)?;
    if oid_tag != 0x06 || oid_val != OID_ECDSA_WITH_SHA256 || !rest.is_empty() {
        return Err(CoreError::UnsupportedSuite(0));
    }
    Ok(())
}

struct ParsedX509P256Cert<'a> {
    tbs_der: &'a [u8],
    issuer_der: &'a [u8],
    subject_der: &'a [u8],
    not_before_unix: u64,
    not_after_unix: u64,
    pubkey_uncompressed: [u8; 65],
    is_ca: bool,
    path_len_constraint: Option<u32>,
    has_key_usage: bool,
    digital_signature: bool,
    key_cert_sign: bool,
    sig_r: [u8; 32],
    sig_s: [u8; 32],
}

fn parse_x509_p256_cert(der: &[u8]) -> Result<ParsedX509P256Cert<'_>, CoreError> {
    let (outer_tag, _, outer_body, outer_tail) = parse_der_tlv(der)?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        return Err(CoreError::MalformedEnvelope);
    }

    let (tbs_tag, tbs_der, tbs_body, rest) = parse_der_tlv(outer_body)?;
    if tbs_tag != 0x30 {
        return Err(CoreError::MalformedEnvelope);
    }
    let (sig_alg_tag, outer_sig_alg_der, outer_sig_alg_body, rest) = parse_der_tlv(rest)?;
    if sig_alg_tag != 0x30 {
        return Err(CoreError::MalformedEnvelope);
    }
    verify_ecdsa_sha256_alg_id(outer_sig_alg_body)?;

    let (sig_val_tag, _, sig_val_body, rest) = parse_der_tlv(rest)?;
    if sig_val_tag != 0x03 || !rest.is_empty() || sig_val_body.is_empty() || sig_val_body[0] != 0x00 {
        return Err(CoreError::MalformedEnvelope);
    }
    let (sig_r, sig_s) = parse_der_ecdsa_sig(&sig_val_body[1..])?;

    // Parse TBSCertificate: require explicit [0] version == v3 (INTEGER 2).
    let (ver_ctx_tag, _, ver_ctx_body, rest) = parse_der_tlv(tbs_body)?;
    if ver_ctx_tag != 0xA0 {
        return Err(CoreError::MalformedEnvelope);
    }
    let (ver_tag, _, ver_val, ver_tail) = parse_der_tlv(ver_ctx_body)?;
    if ver_tag != 0x02 || ver_val != [0x02] || !ver_tail.is_empty() {
        return Err(CoreError::UnsupportedSuite(0));
    }

    // serialNumber
    let (serial_tag, _, serial_val, rest) = parse_der_tlv(rest)?;
    if serial_tag != 0x02 || serial_val.is_empty() {
        return Err(CoreError::MalformedEnvelope);
    }

    // signature AlgorithmIdentifier (must match outer signatureAlgorithm verbatim)
    let (tbs_sig_tag, tbs_sig_alg_der, tbs_sig_alg_body, rest) = parse_der_tlv(rest)?;
    if tbs_sig_tag != 0x30 || tbs_sig_alg_der != outer_sig_alg_der {
        return Err(CoreError::MalformedEnvelope);
    }
    verify_ecdsa_sha256_alg_id(tbs_sig_alg_body)?;

    // issuer Name
    let (issuer_tag, issuer_der, _, rest) = parse_der_tlv(rest)?;
    if issuer_tag != 0x30 {
        return Err(CoreError::MalformedEnvelope);
    }

    // validity SEQUENCE { notBefore, notAfter }
    let (val_tag, _, val_body, rest) = parse_der_tlv(rest)?;
    if val_tag != 0x30 {
        return Err(CoreError::MalformedEnvelope);
    }
    let (nb_tag, _, nb_val, val_rest) = parse_der_tlv(val_body)?;
    let (na_tag, _, na_val, val_tail) = parse_der_tlv(val_rest)?;
    if !val_tail.is_empty() {
        return Err(CoreError::MalformedEnvelope);
    }
    let not_before_unix = parse_x509_time_unix(nb_tag, nb_val)?;
    let not_after_unix = parse_x509_time_unix(na_tag, na_val)?;
    if not_before_unix > not_after_unix {
        return Err(CoreError::MalformedEnvelope);
    }

    // subject Name
    let (subj_tag, subject_der, _, rest) = parse_der_tlv(rest)?;
    if subj_tag != 0x30 {
        return Err(CoreError::MalformedEnvelope);
    }

    // subjectPublicKeyInfo: require id-ecPublicKey + prime256v1 + uncompressed 65B point on curve.
    let (spki_tag, _, spki_body, mut rest) = parse_der_tlv(rest)?;
    if spki_tag != 0x30 {
        return Err(CoreError::MalformedEnvelope);
    }
    let (spki_alg_tag, _, spki_alg_body, spki_rest) = parse_der_tlv(spki_body)?;
    if spki_alg_tag != 0x30 {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    let (pk_oid_tag, _, pk_oid_val, spki_alg_rest) = parse_der_tlv(spki_alg_body)?;
    let (crv_oid_tag, _, crv_oid_val, spki_alg_tail) = parse_der_tlv(spki_alg_rest)?;
    if pk_oid_tag != 0x06
        || pk_oid_val != OID_ID_EC_PUBLIC_KEY
        || crv_oid_tag != 0x06
        || crv_oid_val != OID_PRIME256V1
        || !spki_alg_tail.is_empty()
    {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    let (pk_bits_tag, _, pk_bits_body, spki_tail) = parse_der_tlv(spki_rest)?;
    if pk_bits_tag != 0x03
        || !spki_tail.is_empty()
        || pk_bits_body.len() != 66
        || pk_bits_body[0] != 0x00
    {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    let mut pubkey_uncompressed = [0u8; 65];
    pubkey_uncompressed.copy_from_slice(&pk_bits_body[1..66]);
    P256Point::from_uncompressed_bytes(&pubkey_uncompressed)?;

    // Optional [1] issuerUniqueID, [2] subjectUniqueID, [3] EXPLICIT extensions.
    let mut is_ca = false;
    let mut path_len_constraint = None;
    let mut has_key_usage = false;
    let mut digital_signature = false;
    let mut key_cert_sign = false;
    let mut seen_bc = false;
    let mut seen_ku = false;

    while !rest.is_empty() {
        let (opt_tag, _, opt_body, next_rest) = parse_der_tlv(rest)?;
        rest = next_rest;
        match opt_tag {
            0x81 | 0x82 => {}
            0xA3 => {
                if !rest.is_empty() {
                    return Err(CoreError::MalformedEnvelope);
                }
                let (exts_tag, _, mut exts_body, exts_tail) = parse_der_tlv(opt_body)?;
                if exts_tag != 0x30 || !exts_tail.is_empty() {
                    return Err(CoreError::MalformedEnvelope);
                }
                while !exts_body.is_empty() {
                    let (ext_tag, _, ext_body, next_exts) = parse_der_tlv(exts_body)?;
                    exts_body = next_exts;
                    if ext_tag != 0x30 {
                        return Err(CoreError::MalformedEnvelope);
                    }
                    let (oid_tag, _, oid_val, mut ext_rest) = parse_der_tlv(ext_body)?;
                    if oid_tag != 0x06 {
                        return Err(CoreError::MalformedEnvelope);
                    }
                    if ext_rest.first() == Some(&0x01) {
                        let (bool_tag, _, bool_val, after_bool) = parse_der_tlv(ext_rest)?;
                        if bool_tag != 0x01 || bool_val.len() != 1 {
                            return Err(CoreError::MalformedEnvelope);
                        }
                        ext_rest = after_bool;
                    }
                    let (val_tag, _, val_octets, ext_tail) = parse_der_tlv(ext_rest)?;
                    if val_tag != 0x04 || !ext_tail.is_empty() {
                        return Err(CoreError::MalformedEnvelope);
                    }

                    if oid_val == OID_BASIC_CONSTRAINTS {
                        if seen_bc {
                            return Err(CoreError::MalformedEnvelope);
                        }
                        seen_bc = true;
                        let (bc_tag, _, mut bc_body, bc_tail) = parse_der_tlv(val_octets)?;
                        if bc_tag != 0x30 || !bc_tail.is_empty() {
                            return Err(CoreError::MalformedEnvelope);
                        }
                        if bc_body.first() == Some(&0x01) {
                            let (_, _, bval, next_bc) = parse_der_tlv(bc_body)?;
                            if bval.len() != 1 || (bval[0] != 0x00 && bval[0] != 0xFF) {
                                return Err(CoreError::MalformedEnvelope);
                            }
                            is_ca = bval[0] == 0xFF;
                            bc_body = next_bc;
                        }
                        if !bc_body.is_empty() {
                            let (pl_tag, _, pl_val, pl_tail) = parse_der_tlv(bc_body)?;
                            if pl_tag != 0x02 || !pl_tail.is_empty() || pl_val.is_empty() || pl_val.len() > 4 || (pl_val[0] & 0x80) != 0 {
                                return Err(CoreError::MalformedEnvelope);
                            }
                            let mut pl = 0u32;
                            for &b in pl_val {
                                pl = (pl << 8) | (b as u32);
                            }
                            path_len_constraint = Some(pl);
                        }
                    } else if oid_val == OID_KEY_USAGE {
                        if seen_ku {
                            return Err(CoreError::MalformedEnvelope);
                        }
                        seen_ku = true;
                        has_key_usage = true;
                        let (ku_tag, _, ku_bits, ku_tail) = parse_der_tlv(val_octets)?;
                        if ku_tag != 0x03 || !ku_tail.is_empty() || ku_bits.len() < 2 || ku_bits[0] > 7 {
                            return Err(CoreError::MalformedEnvelope);
                        }
                        let byte0 = ku_bits[1];
                        digital_signature = (byte0 & 0x80) != 0;
                        key_cert_sign = (byte0 & 0x04) != 0;
                    }
                }
            }
            _ => return Err(CoreError::MalformedEnvelope),
        }
    }

    Ok(ParsedX509P256Cert {
        tbs_der,
        issuer_der,
        subject_der,
        not_before_unix,
        not_after_unix,
        pubkey_uncompressed,
        is_ca,
        path_len_constraint,
        has_key_usage,
        digital_signature,
        key_cert_sign,
        sig_r,
        sig_s,
    })
}

fn check_cert_validity(cert: &ParsedX509P256Cert<'_>, now_unix: Option<u64>) -> Result<(), CoreError> {
    if let Some(now) = now_unix
        && (now < cert.not_before_unix || now > cert.not_after_unix)
    {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }
    Ok(())
}

fn verify_x509_p256_cert_sig(
    cert: &ParsedX509P256Cert<'_>,
    issuer_pubkey: &[u8; 65],
) -> Result<(), CoreError> {
    let tbs_hash: [u8; 32] = Sha256::digest(cert.tbs_der).into();
    verify_p256_ecdsa_hash(issuer_pubkey, &tbs_hash, &cert.sig_r, &cert.sig_s)
}

fn verify_pck_cert_chain(
    pck_chain_der: &[Vec<u8>],
    root_ca_der: &[u8],
    now_unix: Option<u64>,
) -> Result<[u8; 65], CoreError> {
    if !(2..=3).contains(&pck_chain_der.len()) {
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    // 1. Validate pinned Root CA certificate (must be a valid self-signed CA cert).
    let root = parse_x509_p256_cert(root_ca_der)?;
    if !root.is_ca || !root.key_cert_sign || root.subject_der != root.issuer_der {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    check_cert_validity(&root, now_unix)?;
    verify_x509_p256_cert_sig(&root, &root.pubkey_uncompressed)?;

    // If quote's PCK chain embeds the root cert as element #2, it MUST match the pinned root.
    if pck_chain_der.len() == 3 && !bool::from(pck_chain_der[2].as_slice().ct_eq(root_ca_der)) {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }

    // 2. Validate Intermediate PCK CA signed by the pinned Root CA.
    let intermediate = parse_x509_p256_cert(&pck_chain_der[1])?;
    if !intermediate.is_ca
        || !intermediate.key_cert_sign
        || intermediate.issuer_der != root.subject_der
    {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    if let Some(root_pl) = root.path_len_constraint {
        // 0 intermediate CAs remain below `intermediate` (only leaf follows), which is valid for root_pl >= 0.
        let _ = root_pl;
    }
    check_cert_validity(&intermediate, now_unix)?;
    verify_x509_p256_cert_sig(&intermediate, &root.pubkey_uncompressed)?;

    // 3. Validate Leaf PCK certificate signed by Intermediate PCK CA (must NOT be a CA).
    let leaf = parse_x509_p256_cert(&pck_chain_der[0])?;
    if leaf.is_ca || leaf.issuer_der != intermediate.subject_der {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    if leaf.has_key_usage && !leaf.digital_signature {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    check_cert_validity(&leaf, now_unix)?;
    verify_x509_p256_cert_sig(&leaf, &intermediate.pubkey_uncompressed)?;

    Ok(leaf.pubkey_uncompressed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use crate::split_mx_ecdsa::{P256Scalar, encode_p256_ecdsa_der};

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else if content.len() <= 0xFF {
            out.push(0x81);
            out.push(content.len() as u8);
        } else {
            out.push(0x82);
            out.push((content.len() >> 8) as u8);
            out.push((content.len() & 0xFF) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_oid(val: &[u8]) -> Vec<u8> {
        der_tlv(0x06, val)
    }

    fn der_name(cn: &str) -> Vec<u8> {
        let atv = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0C, cn.as_bytes())]);
        let rdn = der_tlv(0x31, &atv);
        der_seq(&[rdn])
    }

    fn p256_sign_deterministic(priv_scalar: P256Scalar, msg: &[u8], nonce_tag: &[u8]) -> ([u8; 32], [u8; 32]) {
        let msg_hash: [u8; 32] = Sha256::digest(msg).into();
        let z = P256Scalar::from_be_bytes_mod_n(&msg_hash);
        let mut kh = Sha256::new();
        kh.update(priv_scalar.to_be_bytes());
        kh.update(msg_hash);
        kh.update(nonce_tag);
        let k_bytes: [u8; 32] = kh.finalize().into();
        let k = P256Scalar::from_be_bytes_mod_n(&k_bytes);
        let r_pt = P256Point::mul_generator(k);
        let (rx, _) = r_pt.to_affine_xy().unwrap();
        let r = P256Scalar::from_be_bytes_mod_n(&rx);
        let s = k.invert().mul(z.add(r.mul(priv_scalar))).normalize_low_s();
        (r.to_be_bytes(), s.to_be_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_synthetic_x509_p256_cert(
        subject_cn: &str,
        issuer_cn: &str,
        subject_pub: &[u8; 65],
        issuer_priv: P256Scalar,
        is_ca: bool,
        key_usage_byte: u8,
        not_before_utc: &[u8],
        not_after_utc: &[u8],
    ) -> Vec<u8> {
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01, 0x23, 0x45]);
        let sig_alg = der_seq(&[der_oid(OID_ECDSA_WITH_SHA256)]);
        let issuer = der_name(issuer_cn);
        let validity = der_seq(&[
            der_tlv(0x17, not_before_utc),
            der_tlv(0x17, not_after_utc),
        ]);
        let subject = der_name(subject_cn);

        let spki_alg = der_seq(&[der_oid(OID_ID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]);
        let mut pk_bits = vec![0x00u8];
        pk_bits.extend_from_slice(subject_pub);
        let spki = der_seq(&[spki_alg, der_tlv(0x03, &pk_bits)]);

        let bc_inner = if is_ca {
            der_seq(&[der_tlv(0x01, &[0xFF])])
        } else {
            der_seq(&[])
        };
        let bc_ext = der_seq(&[
            der_oid(OID_BASIC_CONSTRAINTS),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &bc_inner),
        ]);
        let ku_bits = der_tlv(0x03, &[0x00, key_usage_byte]);
        let ku_ext = der_seq(&[
            der_oid(OID_KEY_USAGE),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &ku_bits),
        ]);
        let exts = der_tlv(0xA3, &der_seq(&[bc_ext, ku_ext]));

        let tbs = der_seq(&[version, serial, sig_alg.clone(), issuer, validity, subject, spki, exts]);
        let (r, s) = p256_sign_deterministic(issuer_priv, &tbs, subject_cn.as_bytes());
        let sig_der = encode_p256_ecdsa_der(&r, &s);
        let mut sig_bits = vec![0x00u8];
        sig_bits.extend_from_slice(&sig_der);

        der_seq(&[tbs, sig_alg, der_tlv(0x03, &sig_bits)])
    }

    fn der_to_pem(der: &[u8]) -> String {
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        let b64 = BASE64.encode(der);
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(core::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    #[derive(Clone, Copy)]
    struct SyntheticQuoteParams {
        tdattributes: u64,
        mrsignerseam: [u8; 48],
        qe_miscselect: u32,
        qe_reserved2_head: u32,
        qe_attr_flags: u64,
        qe_mrsigner: [u8; 32],
        qe_isvprodid: u16,
        qe_isvsvn: u16,
        leaf_is_ca: bool,
        inter_is_ca: bool,
    }

    impl Default for SyntheticQuoteParams {
        fn default() -> Self {
            Self {
                tdattributes: 0,
                mrsignerseam: [0u8; 48],
                qe_miscselect: 0,
                qe_reserved2_head: 0,
                qe_attr_flags: 0x11, // INIT | PROVISIONKEY (DEBUG=0)
                qe_mrsigner: INTEL_TDQE_MRSIGNER,
                qe_isvprodid: INTEL_TDQE_ISVPRODID,
                qe_isvsvn: 2,
                leaf_is_ca: false,
                inter_is_ca: true,
            }
        }
    }

    fn build_full_synthetic_tdx_quote_v4_with_params(
        report_data: [u8; 64],
        mrtd: [u8; 48],
        params: SyntheticQuoteParams,
    ) -> (Vec<u8>, Vec<u8>) {
        let root_priv = P256Scalar::from_u64(0x1111_2222_3333_4444);
        let inter_priv = P256Scalar::from_u64(0x2222_3333_4444_5555);
        let leaf_priv = P256Scalar::from_u64(0x3333_4444_5555_6666);
        let att_priv = P256Scalar::from_u64(0x4444_5555_6666_7777);

        let root_pub = P256Point::mul_generator(root_priv).to_uncompressed_bytes().unwrap();
        let inter_pub = P256Point::mul_generator(inter_priv).to_uncompressed_bytes().unwrap();
        let leaf_pub = P256Point::mul_generator(leaf_priv).to_uncompressed_bytes().unwrap();
        let att_pub = P256Point::mul_generator(att_priv).to_uncompressed_bytes().unwrap();
        let mut att_pub_64 = [0u8; 64];
        att_pub_64.copy_from_slice(&att_pub[1..65]);

        let root_der = build_synthetic_x509_p256_cert(
            "Test Intel SGX Root CA",
            "Test Intel SGX Root CA",
            &root_pub,
            root_priv,
            true,
            0x06, // keyCertSign | cRLSign
            b"240101000000Z",
            b"351231235959Z",
        );
        let inter_der = build_synthetic_x509_p256_cert(
            "Test Intel SGX PCK Platform CA",
            "Test Intel SGX Root CA",
            &inter_pub,
            root_priv,
            params.inter_is_ca,
            0x06,
            b"240101000000Z",
            b"351231235959Z",
        );
        let leaf_der = build_synthetic_x509_p256_cert(
            "Test Intel SGX PCK Certificate",
            "Test Intel SGX PCK Platform CA",
            &leaf_pub,
            inter_priv,
            params.leaf_is_ca,
            0x80, // digitalSignature
            b"240101000000Z",
            b"351231235959Z",
        );

        let mut pem_chain = String::new();
        pem_chain.push_str(&der_to_pem(&leaf_der));
        pem_chain.push_str(&der_to_pem(&inter_der));
        pem_chain.push_str(&der_to_pem(&root_der));

        let qe_auth_data = b"elektrine-test-qe-auth-data".to_vec();
        let mut qe_report_body = [0u8; TDX_QE_REPORT_BODY_LEN];
        qe_report_body[QE_MISCSELECT_OFFSET..QE_MISCSELECT_OFFSET + 4]
            .copy_from_slice(&params.qe_miscselect.to_le_bytes());
        qe_report_body[QE_ATTRIBUTES_OFFSET..QE_ATTRIBUTES_OFFSET + 8]
            .copy_from_slice(&params.qe_attr_flags.to_le_bytes());
        qe_report_body[QE_RESERVED2_OFFSET..QE_RESERVED2_OFFSET + 4]
            .copy_from_slice(&params.qe_reserved2_head.to_le_bytes());
        qe_report_body[QE_MRSIGNER_OFFSET..QE_MRSIGNER_OFFSET + 32]
            .copy_from_slice(&params.qe_mrsigner);
        qe_report_body[QE_ISVPRODID_OFFSET..QE_ISVPRODID_OFFSET + 2]
            .copy_from_slice(&params.qe_isvprodid.to_le_bytes());
        qe_report_body[QE_ISVSVN_OFFSET..QE_ISVSVN_OFFSET + 2]
            .copy_from_slice(&params.qe_isvsvn.to_le_bytes());
        let mut binding_hasher = Sha256::new();
        binding_hasher.update(att_pub_64);
        binding_hasher.update(&qe_auth_data);
        let binding_digest: [u8; 32] = binding_hasher.finalize().into();
        qe_report_body[TDX_QE_REPORT_DATA_OFFSET..TDX_QE_REPORT_DATA_OFFSET + 32]
            .copy_from_slice(&binding_digest);

        let (qe_r, qe_s) = p256_sign_deterministic(leaf_priv, &qe_report_body, b"qe-report");
        let mut qe_report_sig = [0u8; 64];
        qe_report_sig[..32].copy_from_slice(&qe_r);
        qe_report_sig[32..64].copy_from_slice(&qe_s);

        // Build Type 6 QE Report Certification Data containing nested Type 5 PCK chain.
        let mut cert6_body = Vec::new();
        cert6_body.extend_from_slice(&qe_report_body);
        cert6_body.extend_from_slice(&qe_report_sig);
        cert6_body.extend_from_slice(&(qe_auth_data.len() as u16).to_le_bytes());
        cert6_body.extend_from_slice(&qe_auth_data);
        cert6_body.extend_from_slice(&TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN.to_le_bytes());
        cert6_body.extend_from_slice(&(pem_chain.len() as u32).to_le_bytes());
        cert6_body.extend_from_slice(pem_chain.as_bytes());

        let mut qe_cert_data = Vec::new();
        qe_cert_data.extend_from_slice(&TDX_CERT_DATA_TYPE_QE_REPORT_CERT_DATA.to_le_bytes());
        qe_cert_data.extend_from_slice(&(cert6_body.len() as u32).to_le_bytes());
        qe_cert_data.extend_from_slice(&cert6_body);

        // Build 632-byte quote header + TD quote body.
        let mut prefix = vec![0u8; TDX_SIGNED_PREFIX_LEN];
        prefix[0..2].copy_from_slice(&TDX_QUOTE_VERSION_V4.to_le_bytes());
        prefix[2..4].copy_from_slice(&TDX_ATT_KEY_ECDSA_P256.to_le_bytes());
        prefix[4..8].copy_from_slice(&TDX_TEE_TYPE.to_le_bytes());
        prefix[12..28].copy_from_slice(&INTEL_QE_VENDOR_ID);
        prefix[TDX_HEADER_LEN + 64..TDX_HEADER_LEN + 112].copy_from_slice(&params.mrsignerseam);
        prefix[TDX_HEADER_LEN + 120..TDX_HEADER_LEN + 128]
            .copy_from_slice(&params.tdattributes.to_le_bytes());
        prefix[TDX_HEADER_LEN + 136..TDX_HEADER_LEN + 184].copy_from_slice(&mrtd);
        prefix[TDX_HEADER_LEN + 520..TDX_HEADER_LEN + 584].copy_from_slice(&report_data);

        let (qr, qs) = p256_sign_deterministic(att_priv, &prefix, b"tdx-quote");
        let sig_data_len = (64 + 64 + qe_cert_data.len()) as u32;

        let mut quote = Vec::with_capacity(TDX_SIGNED_PREFIX_LEN + 4 + sig_data_len as usize);
        quote.extend_from_slice(&prefix);
        quote.extend_from_slice(&sig_data_len.to_le_bytes());
        quote.extend_from_slice(&qr);
        quote.extend_from_slice(&qs);
        quote.extend_from_slice(&att_pub_64);
        quote.extend_from_slice(&qe_cert_data);

        (quote, root_der)
    }

    fn build_full_synthetic_tdx_quote_v4(
        report_data: [u8; 64],
        mrtd: [u8; 48],
        debug_bit: bool,
        leaf_is_ca: bool,
        inter_is_ca: bool,
    ) -> (Vec<u8>, Vec<u8>) {
        build_full_synthetic_tdx_quote_v4_with_params(
            report_data,
            mrtd,
            SyntheticQuoteParams {
                tdattributes: if debug_bit { TD_ATTR_DEBUG } else { 0 },
                leaf_is_ca,
                inter_is_ca,
                ..SyntheticQuoteParams::default()
            },
        )
    }

    fn build_test_tdx_quote(debug_bit: bool, report_data: [u8; 64]) -> Vec<u8> {
        let mut buf = vec![0u8; TDX_MIN_QUOTE_LEN + 8];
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

    #[test]
    fn embedded_official_intel_sgx_root_ca_parses_matches_pin_and_self_verifies() {
        let der = decode_pinned_intel_sgx_root_ca_der().unwrap();
        let parsed = parse_x509_p256_cert(&der).unwrap();
        assert!(parsed.is_ca);
        assert!(parsed.key_cert_sign);
        assert_eq!(parsed.path_len_constraint, Some(1));
        assert_eq!(parsed.subject_der, parsed.issuer_der);
        verify_x509_p256_cert_sig(&parsed, &parsed.pubkey_uncompressed).unwrap();
        // Valid in 2026 (between May 2018 and Dec 2049).
        check_cert_validity(&parsed, Some(1_767_225_600)).unwrap();
        // Expired after 2050.
        assert!(check_cert_validity(&parsed, Some(2_600_000_000)).is_err());
    }

    #[test]
    fn tdx_quote_v4_full_dcap_verification_enforces_qe_binding_pck_chain_and_mrtd_pins() {
        let rd = [0x5Au8; 64];
        let mrtd = [0xCDu8; 48];
        let now_2026 = 1_767_225_600u64;

        let (valid_quote, root_der) =
            build_full_synthetic_tdx_quote_v4(rd, mrtd, false, false, true);

        let opts = TdxVerifyOptions {
            pinned_mrtds: &[mrtd],
            now_unix: Some(now_2026),
            custom_root_ca_der: Some(&root_der),
            expected_qe_mrsigner: None,
            min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
        };
        let verified = verify_tdx_quote_v4_full(&valid_quote, &rd, &opts).unwrap();
        assert_eq!(verified.mrtd, mrtd);
        assert_eq!(verified.report_data, rd);

        // 1. Fail closed when pinned_mrtds is empty.
        let empty_pins = TdxVerifyOptions {
            pinned_mrtds: &[],
            now_unix: Some(now_2026),
            custom_root_ca_der: Some(&root_der),
            expected_qe_mrsigner: None,
            min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
        };
        assert!(verify_tdx_quote_v4_full(&valid_quote, &rd, &empty_pins).is_err());

        // 2. Reject unpinned MRTD.
        let wrong_mrtd = [0x11u8; 48];
        let wrong_pins = TdxVerifyOptions {
            pinned_mrtds: &[wrong_mrtd],
            now_unix: Some(now_2026),
            custom_root_ca_der: Some(&root_der),
            expected_qe_mrsigner: None,
            min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
        };
        assert!(verify_tdx_quote_v4_full(&valid_quote, &rd, &wrong_pins).is_err());

        // 3. Reject mismatched report_data.
        assert!(verify_tdx_quote_v4_full(&valid_quote, &[0x22u8; 64], &opts).is_err());

        // 4. Reject quote verified against real Intel Root CA (synthetic chain is untrusted!).
        let intel_root_opts = TdxVerifyOptions {
            pinned_mrtds: &[mrtd],
            now_unix: Some(now_2026),
            custom_root_ca_der: None,
            expected_qe_mrsigner: None,
            min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
        };
        assert!(verify_tdx_quote_v4_full(&valid_quote, &rd, &intel_root_opts).is_err());

        // 5. Reject forged self-signed quote with attacker att_pubkey (fails QE binding).
        let mut forged = valid_quote.clone();
        let rogue_priv = P256Scalar::from_u64(0x9999_8888_7777_6666);
        let rogue_pub = P256Point::mul_generator(rogue_priv).to_uncompressed_bytes().unwrap();
        let (rr, rs) = p256_sign_deterministic(rogue_priv, &forged[..TDX_SIGNED_PREFIX_LEN], b"forged");
        forged[636..668].copy_from_slice(&rr);
        forged[668..700].copy_from_slice(&rs);
        forged[700..764].copy_from_slice(&rogue_pub[1..65]);
        assert!(verify_tdx_quote_v4_full(&forged, &rd, &opts).is_err());

        // 6. Reject tampered quote body (fails quote signature).
        let mut tampered_body = valid_quote.clone();
        tampered_body[TDX_HEADER_LEN + 328] ^= 0x01; // flip RTMR0 bit
        assert!(verify_tdx_quote_v4_full(&tampered_body, &rd, &opts).is_err());

        // 7. Reject tampered QE report signature.
        let mut tampered_qe_sig = valid_quote.clone();
        let qe_sig_offset = 764 + 6 + TDX_QE_REPORT_BODY_LEN;
        tampered_qe_sig[qe_sig_offset] ^= 0xFF;
        assert!(verify_tdx_quote_v4_full(&tampered_qe_sig, &rd, &opts).is_err());

        // 8. Reject expired timestamp.
        let expired_opts = TdxVerifyOptions {
            pinned_mrtds: &[mrtd],
            now_unix: Some(2_500_000_000),
            custom_root_ca_der: Some(&root_der),
            expected_qe_mrsigner: None,
            min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
        };
        assert!(verify_tdx_quote_v4_full(&valid_quote, &rd, &expired_opts).is_err());

        // 9. Reject leaf PCK certificate with BasicConstraints cA=TRUE.
        let (ca_leaf_quote, ca_leaf_root) =
            build_full_synthetic_tdx_quote_v4(rd, mrtd, false, true, true);
        let ca_leaf_opts = TdxVerifyOptions {
            pinned_mrtds: &[mrtd],
            now_unix: Some(now_2026),
            custom_root_ca_der: Some(&ca_leaf_root),
            expected_qe_mrsigner: None,
            min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
        };
        assert!(verify_tdx_quote_v4_full(&ca_leaf_quote, &rd, &ca_leaf_opts).is_err());

        // 10. Reject intermediate PCK CA with BasicConstraints cA=FALSE.
        let (non_ca_inter_quote, non_ca_inter_root) =
            build_full_synthetic_tdx_quote_v4(rd, mrtd, false, false, false);
        let non_ca_inter_opts = TdxVerifyOptions {
            pinned_mrtds: &[mrtd],
            now_unix: Some(now_2026),
            custom_root_ca_der: Some(&non_ca_inter_root),
            expected_qe_mrsigner: None,
            min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
        };
        assert!(verify_tdx_quote_v4_full(&non_ca_inter_quote, &rd, &non_ca_inter_opts).is_err());

        // 11. Reject DEBUG == 1 even with valid signatures and chain.
        let (debug_quote, debug_root) =
            build_full_synthetic_tdx_quote_v4(rd, mrtd, true, false, true);
        let debug_opts = TdxVerifyOptions {
            pinned_mrtds: &[mrtd],
            now_unix: Some(now_2026),
            custom_root_ca_der: Some(&debug_root),
            expected_qe_mrsigner: None,
            min_tdqe_isvsvn: DEFAULT_MIN_TDQE_ISVSVN,
        };
        assert!(verify_tdx_quote_v4_full(&debug_quote, &rd, &debug_opts).is_err());
    }

    #[test]
    fn crit02_rejects_rogue_qe_identity_debug_qe_and_forbidden_td_attributes() {
        let rd = [0x77u8; 64];
        let mrtd = [0x99u8; 48];
        let now_2026 = 1_767_225_600u64;

        let check_rejected = |params: SyntheticQuoteParams, min_svn: u16| {
            let (q, root_der) = build_full_synthetic_tdx_quote_v4_with_params(rd, mrtd, params);
            let opts = TdxVerifyOptions {
                pinned_mrtds: &[mrtd],
                now_unix: Some(now_2026),
                custom_root_ca_der: Some(&root_der),
                expected_qe_mrsigner: None,
                min_tdqe_isvsvn: min_svn,
            };
            assert!(verify_tdx_quote_v4_full(&q, &rd, &opts).is_err());
        };

        // 1. Custom/attacker SGX QE with different MRSIGNER MUST be rejected.
        check_rejected(
            SyntheticQuoteParams {
                qe_mrsigner: [0x11u8; 32],
                ..SyntheticQuoteParams::default()
            },
            1,
        );

        // 2. SGX QE with DEBUG bit (0x02) set MUST be rejected.
        check_rejected(
            SyntheticQuoteParams {
                qe_attr_flags: 0x11 | SGX_ATTR_FLAG_DEBUG,
                ..SyntheticQuoteParams::default()
            },
            1,
        );

        // 3. SGX QE with wrong ISVPRODID (e.g. SGX QE3 = 1 instead of TDQE = 2) MUST be rejected.
        check_rejected(
            SyntheticQuoteParams {
                qe_isvprodid: 1,
                ..SyntheticQuoteParams::default()
            },
            1,
        );

        // 4. SGX QE with ISVSVN below floor (0 < 1 or 1 < 2) MUST be rejected.
        check_rejected(
            SyntheticQuoteParams {
                qe_isvsvn: 0,
                ..SyntheticQuoteParams::default()
            },
            1,
        );
        check_rejected(
            SyntheticQuoteParams {
                qe_isvsvn: 1,
                ..SyntheticQuoteParams::default()
            },
            2,
        );

        // 5. SGX QE with non-zero miscselect or reserved2 MUST be rejected.
        check_rejected(
            SyntheticQuoteParams {
                qe_miscselect: 1,
                ..SyntheticQuoteParams::default()
            },
            1,
        );
        check_rejected(
            SyntheticQuoteParams {
                qe_reserved2_head: 1,
                ..SyntheticQuoteParams::default()
            },
            1,
        );

        // 6. TDX quote with MIGRATABLE (bit 29) or PERFMON (bit 63) set MUST be rejected.
        check_rejected(
            SyntheticQuoteParams {
                tdattributes: TD_ATTR_MIGRATABLE,
                ..SyntheticQuoteParams::default()
            },
            1,
        );
        check_rejected(
            SyntheticQuoteParams {
                tdattributes: TD_ATTR_PERFMON,
                ..SyntheticQuoteParams::default()
            },
            1,
        );

        // 7. Non-zero MRSIGNERSEAM (non-Intel TDX module) MUST be rejected.
        check_rejected(
            SyntheticQuoteParams {
                mrsignerseam: [0x22u8; 48],
                ..SyntheticQuoteParams::default()
            },
            1,
        );

        // 8. Explicit expected_qe_mrsigner override works when provided and rejects mismatch.
        let custom_signer = [0x44u8; 32];
        let (custom_q, custom_root) = build_full_synthetic_tdx_quote_v4_with_params(
            rd,
            mrtd,
            SyntheticQuoteParams {
                qe_mrsigner: custom_signer,
                ..SyntheticQuoteParams::default()
            },
        );
        let override_opts = TdxVerifyOptions {
            pinned_mrtds: &[mrtd],
            now_unix: Some(now_2026),
            custom_root_ca_der: Some(&custom_root),
            expected_qe_mrsigner: Some(&custom_signer),
            min_tdqe_isvsvn: 1,
        };
        assert!(verify_tdx_quote_v4_full(&custom_q, &rd, &override_opts).is_ok());
    }
}
