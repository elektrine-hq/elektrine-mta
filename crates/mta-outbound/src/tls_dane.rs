use std::io;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use der::{Decode, Header, Reader, SliceReader, Tag, TagNumber};
use elektrine_core::CoreError;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::rdata::TLSA;
use mail_auth::crypto::{Algorithm, HashOutput, RsaKey, Sha256 as MailSha256, SigningKey};
use mail_auth::headers::Writable;
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::{Error as RustlsError, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub const MAX_RAM_DEFERRAL_RETRIES: u8 = 4;

pub const MAX_RAM_RING_CAPACITY: usize = 2_048;

pub const MAX_RAM_RING_BYTES: usize = 192 * 1_048_576;

#[derive(Debug)]
pub enum DispatcherError {
    MissingDkimDomain(String),
    DkimSign(String),
    DnsResolution(String),
    DaneTls(String),
    RemoteTempDeferral4xx(String),
    RemoteHardBounce5xx(String),
    Crypto(CoreError),
    Io(io::Error),
}

impl DispatcherError {
    pub fn sanitized_log_code(&self) -> &'static str {
        match self {
            Self::MissingDkimDomain(_) => "missing_dkim_domain",
            Self::DkimSign(_) => "dkim_sign_error",
            Self::DnsResolution(_) => "dns_resolution_error",
            Self::DaneTls(_) => "tls_or_dane_error",
            Self::RemoteTempDeferral4xx(_) => "remote_4xx_deferral",
            Self::RemoteHardBounce5xx(_) => "remote_5xx_hard_bounce",
            Self::Crypto(_) => "crypto_error",
            Self::Io(_) => "io_error",
        }
    }
}

impl std::fmt::Display for DispatcherError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingDkimDomain(domain) => {
                write!(f, "missing DKIM key material for domain {domain}")
            }
            Self::DkimSign(msg) => write!(f, "DKIM signing error: {msg}"),
            Self::DnsResolution(msg) => write!(f, "DNSSEC / MX resolution failed: {msg}"),
            Self::DaneTls(msg) => write!(f, "TLS 1.3 / DANE verification failed: {msg}"),
            Self::RemoteTempDeferral4xx(msg) => {
                write!(f, "remote MTA temporary 4xx deferral: {msg}")
            }
            Self::RemoteHardBounce5xx(msg) => {
                write!(f, "remote MTA permanent 5xx hard bounce: {msg}")
            }
            Self::Crypto(e) => write!(f, "cryptographic error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for DispatcherError {}

impl From<CoreError> for DispatcherError {
    fn from(err: CoreError) -> Self {
        Self::Crypto(err)
    }
}

impl From<io::Error> for DispatcherError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<monarch::MonarchError> for DispatcherError {
    fn from(err: monarch::MonarchError) -> Self {
        match err {
            monarch::MonarchError::Io(e) => Self::Io(e),
            monarch::MonarchError::Crypto(e) => Self::Crypto(e),
        }
    }
}

pub struct RsaSigningKeyRef<'a>(pub &'a RsaKey<MailSha256>);

impl SigningKey for RsaSigningKeyRef<'_> {
    type Hasher = MailSha256;

    fn sign(&self, input: impl Writable) -> mail_auth::Result<Vec<u8>> {
        self.0.sign(input)
    }

    fn hash(&self, data: impl Writable) -> HashOutput {
        self.0.hash(data)
    }

    fn algorithm(&self) -> Algorithm {
        self.0.algorithm()
    }

    fn heap_size(&self) -> usize {
        self.0.heap_size()
    }
}

pub(crate) fn is_nsec_proof_absent(proof: Proof) -> bool {
    matches!(proof, Proof::Secure | Proof::Insecure)
}

pub(crate) fn is_nsec_proof_secure(proof: Proof) -> bool {
    proof == Proof::Secure
}

pub(crate) fn is_dns_record_absent(err: &NetError) -> bool {
    match err {
        NetError::Dns(DnsError::NoRecordsFound(no_records)) => matches!(
            no_records.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ),
        // MED-2: Only treat NSEC negative answers as record absence when proven
        // Secure or Insecure. Proof::Indeterminate and Proof::Bogus fail closed.
        NetError::Dns(DnsError::Nsec { proof, .. }) => is_nsec_proof_absent(*proof),
        _ => false,
    }
}

pub(crate) fn is_dns_record_absent_dnssec_proven(err: &NetError) -> bool {
    match err {
        NetError::Dns(DnsError::Nsec { proof, .. }) => is_nsec_proof_secure(*proof),
        NetError::Dns(DnsError::NoRecordsFound(nr)) => {
            nr.soa.as_deref().is_some_and(|r| r.proof == Proof::Secure)
                || nr
                    .authorities
                    .as_deref()
                    .is_some_and(|auths| auths.iter().any(|r| r.proof == Proof::Secure))
        }
        _ => false,
    }
}

pub(crate) fn tlsa_matches_cert_der(tlsa: &TLSA, cert_der: &[u8]) -> bool {
    let selected = match u8::from(tlsa.selector) {
        0 => cert_der,
        1 => {
            let Some(spki) = extract_der_spki_slice(cert_der) else {
                return false;
            };
            spki
        }
        _ => return false,
    };
    match u8::from(tlsa.matching) {
        0 => selected == tlsa.cert_data.as_slice(),
        1 => Sha256::digest(selected).as_slice() == tlsa.cert_data.as_slice(),
        2 => Sha512::digest(selected).as_slice() == tlsa.cert_data.as_slice(),
        _ => false,
    }
}

pub(crate) fn verify_dane_tlsa_server_cert(
    tlsa_records: &[TLSA],
    webpki_verifier: &rustls::client::WebPkiServerVerifier,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
    ocsp_response: &[u8],
    now: UnixTime,
) -> Result<ServerCertVerified, RustlsError> {
    static RING_PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    let provider = RING_PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone();

    for tlsa in tlsa_records {
        let usage = u8::from(tlsa.cert_usage);
        match usage {
            3 => {
                if tlsa_matches_cert_der(tlsa, end_entity.as_ref()) {
                    return Ok(ServerCertVerified::assertion());
                }
            }
            1 => {
                if webpki_verifier
                    .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                    .is_ok()
                    && tlsa_matches_cert_der(tlsa, end_entity.as_ref())
                {
                    return Ok(ServerCertVerified::assertion());
                }
            }
            2 | 0 => {
                if usage == 0
                    && webpki_verifier
                        .verify_server_cert(
                            end_entity,
                            intermediates,
                            server_name,
                            ocsp_response,
                            now,
                        )
                        .is_err()
                {
                    continue;
                }

                let mut ta_candidates: Vec<&CertificateDer<'_>> = intermediates.iter().collect();
                if usage == 2 && cert_has_basic_constraints_ca_true(end_entity.as_ref()) {
                    ta_candidates.push(end_entity);
                }

                for ta_cert in ta_candidates {
                    if !cert_has_basic_constraints_ca_true(ta_cert.as_ref())
                        || !tlsa_matches_cert_der(tlsa, ta_cert.as_ref())
                    {
                        continue;
                    }
                    let mut ta_root_store = RootCertStore::empty();
                    if ta_root_store.add(ta_cert.clone()).is_err() {
                        continue;
                    }
                    let Ok(ta_verifier) =
                        rustls::client::WebPkiServerVerifier::builder_with_provider(
                            Arc::new(ta_root_store),
                            Arc::clone(&provider),
                        )
                        .build()
                    else {
                        continue;
                    };
                    if ta_verifier
                        .verify_server_cert(
                            end_entity,
                            intermediates,
                            server_name,
                            ocsp_response,
                            now,
                        )
                        .is_ok()
                    {
                        return Ok(ServerCertVerified::assertion());
                    }
                }
            }
            _ => continue,
        }
    }

    Err(RustlsError::General(
        "remote MX certificate failed DANE TLSA verification".into(),
    ))
}

fn enter_sequence<'a>(reader: &mut SliceReader<'a>) -> Option<SliceReader<'a>> {
    let header = Header::decode(reader).ok()?;
    if header.tag() != Tag::Sequence {
        return None;
    }
    let body = reader.read_slice(header.length()).ok()?;
    SliceReader::new(body).ok()
}

fn enter_tbs_certificate(cert_der: &[u8]) -> Option<SliceReader<'_>> {
    let mut cert = SliceReader::new(cert_der).ok()?;
    let mut cert_body = enter_sequence(&mut cert)?;
    let mut tbs = enter_sequence(&mut cert_body)?;
    let version_tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(0),
    };
    if Header::peek(&tbs).ok().map(|h| h.tag()) == Some(version_tag) {
        let _ = tbs.tlv_bytes().ok()?;
    }
    Some(tbs)
}

pub(crate) fn extract_der_spki_slice(cert_der: &[u8]) -> Option<&[u8]> {
    let mut tbs = enter_tbs_certificate(cert_der)?;
    for _ in 0..5 {
        let _ = tbs.tlv_bytes().ok()?;
    }
    if Header::peek(&tbs).ok()?.tag() != Tag::Sequence {
        return None;
    }
    tbs.tlv_bytes().ok()
}

pub(crate) fn cert_has_basic_constraints_ca_true(cert_der: &[u8]) -> bool {
    fn parse_ca_flag(cert_der: &[u8]) -> Option<bool> {
        let mut tbs = enter_tbs_certificate(cert_der)?;
        for _ in 0..6 {
            let _ = tbs.tlv_bytes().ok()?;
        }
        let exts_tag = Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(3),
        };
        while !tbs.is_finished() {
            let hdr = Header::decode(&mut tbs).ok()?;
            let field_bytes = tbs.read_slice(hdr.length()).ok()?;
            if hdr.tag() == exts_tag {
                let mut exts_wrapper = SliceReader::new(field_bytes).ok()?;
                let mut exts_seq = enter_sequence(&mut exts_wrapper)?;
                while !exts_seq.is_finished() {
                    let mut ext = enter_sequence(&mut exts_seq)?;
                    let oid_hdr = Header::decode(&mut ext).ok()?;
                    if oid_hdr.tag() != Tag::ObjectIdentifier {
                        return None;
                    }
                    let oid_bytes = ext.read_slice(oid_hdr.length()).ok()?;
                    if Header::peek(&ext).ok().map(|h| h.tag()) == Some(Tag::Boolean) {
                        let _ = ext.tlv_bytes().ok()?;
                    }
                    let val_hdr = Header::decode(&mut ext).ok()?;
                    if val_hdr.tag() != Tag::OctetString {
                        return None;
                    }
                    let octets = ext.read_slice(val_hdr.length()).ok()?;
                    if oid_bytes == [0x55, 0x1D, 0x13] {
                        let mut bc_outer = SliceReader::new(octets).ok()?;
                        let mut bc = enter_sequence(&mut bc_outer)?;
                        if bc.is_finished() {
                            return Some(false);
                        }
                        if Header::peek(&bc).ok()?.tag() == Tag::Boolean {
                            return bc.decode::<bool>().ok();
                        }
                        return Some(false);
                    }
                }
            }
        }
        Some(false)
    }

    parse_ca_flag(cert_der).unwrap_or(false)
}

pub fn build_dot_stuffed_smtp_data(signed_mime: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(signed_mime.len() + 256));
    let mut i = 0usize;
    let mut at_line_start = true;

    while i < signed_mime.len() {
        let b = signed_mime[i];
        if b == b'\r' {
            buf.extend_from_slice(b"\r\n");
            if signed_mime.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
            at_line_start = true;
        } else if b == b'\n' {
            buf.extend_from_slice(b"\r\n");
            i += 1;
            at_line_start = true;
        } else {
            if at_line_start && b == b'.' {
                buf.push(b'.');
            }
            buf.push(b);
            at_line_start = false;
            i += 1;
        }
    }

    if !buf.is_empty() && !buf.ends_with(b"\r\n") {
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b".\r\n");
    buf
}

pub fn format_rfc5322_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_rfc5322_utc_at_secs(secs)
}

pub fn format_rfc5322_utc_at_secs(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }

    let weekdays = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let wd = weekdays[(days.rem_euclid(7)) as usize];
    let mon = months[(m as usize).saturating_sub(1)];

    format!("{wd}, {d:02} {mon} {y:04} {hour:02}:{minute:02}:{second:02} +0000")
}

pub fn strip_jpeg_exif_in_ram(jpeg: &[u8]) -> Vec<u8> {
    if jpeg.len() < 4 || jpeg[0..2] != [0xFF, 0xD8] {
        return jpeg.to_vec();
    }
    let mut out = Vec::with_capacity(jpeg.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut idx = 2usize;

    while idx + 1 < jpeg.len() {
        if jpeg[idx] != 0xFF {
            out.extend_from_slice(&jpeg[idx..]);
            break;
        }
        // ITU-T T.81 §B.1.1.2: any marker may be preceded by 0xFF fill bytes.
        while idx + 1 < jpeg.len() && jpeg[idx + 1] == 0xFF {
            idx += 1;
        }
        if idx + 1 >= jpeg.len() {
            break;
        }
        let marker = jpeg[idx + 1];
        // Start of Scan (0xDA) or End of Image (0xD9): copy remaining stream verbatim.
        if marker == 0xDA || marker == 0xD9 {
            out.extend_from_slice(&jpeg[idx..]);
            break;
        }
        // Standalone markers with no 2-byte length field: TEM (0x01), RST0..=RST7 (0xD0..=0xD7), SOI (0xD8).
        if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            idx += 2;
            continue;
        }
        // Stuffed byte 0x00 outside entropy-coded data is invalid; stop safely.
        if marker == 0x00 {
            break;
        }
        if idx + 4 > jpeg.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([jpeg[idx + 2], jpeg[idx + 3]]) as usize;
        if seg_len < 2 || idx + 2 + seg_len > jpeg.len() {
            break;
        }
        let is_metadata = (0xE1..=0xEF).contains(&marker) || marker == 0xFE;
        if !is_metadata {
            out.extend_from_slice(&jpeg[idx..idx + 2 + seg_len]);
        }
        idx += 2 + seg_len;
    }
    out
}

pub fn is_public_routable_smtp_ip(ip: IpAddr) -> bool {
    let canonical = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
    };

    match canonical {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 0 {
                return false;
            }
            if o[0] == 10 {
                return false;
            }
            if o[0] == 100 && (o[1] & 0xC0) == 64 {
                return false;
            }
            if o[0] == 127 {
                return false;
            }
            if o[0] == 169 && o[1] == 254 {
                return false;
            }
            if o[0] == 172 && (16..=31).contains(&o[1]) {
                return false;
            }
            if o[0] == 192 && o[1] == 0 && o[2] == 0 {
                return false;
            }
            if o[0] == 192 && o[1] == 0 && o[2] == 2 {
                return false;
            }
            if o[0] == 192 && o[1] == 88 && o[2] == 99 {
                return false;
            }
            if o[0] == 192 && o[1] == 168 {
                return false;
            }
            if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
                return false;
            }
            if o[0] == 198 && o[1] == 51 && o[2] == 100 {
                return false;
            }
            if o[0] == 203 && o[1] == 0 && o[2] == 113 {
                return false;
            }
            if o[0] >= 224 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // LOW-7: Restrict IPv6 strictly to IANA Global Unicast (2000::/3).
            if (s[0] & 0xe000) != 0x2000 {
                return false;
            }
            // Exclude special-purpose allocations inside 2000::/3:
            // 2001:0000::/32 (Teredo)
            if s[0] == 0x2001 && s[1] == 0x0000 {
                return false;
            }
            // 2001:0002::/48 (Benchmarking)
            if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000 {
                return false;
            }
            // 2001:0010::/28 (ORCHID) and 2001:0020::/28 (ORCHIDv2)
            if s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020) {
                return false;
            }
            // 2001:0db8::/32 (Documentation, RFC 3849)
            if s[0] == 0x2001 && s[1] == 0x0db8 {
                return false;
            }
            // 2002::/16 (6to4)
            if s[0] == 0x2002 {
                return false;
            }
            // 3fff::/20 (Documentation, RFC 9637)
            if s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000 {
                return false;
            }
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn jpeg_exif_stripper_removes_app1_gps_segment() {
        let raw_jpeg = vec![
            0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0x00, 0x00, 0xFF, 0xDB,
            0x00, 0x04, 0x00, 0x10, 0xFF, 0xD9,
        ];
        let scrubbed = strip_jpeg_exif_in_ram(&raw_jpeg);
        assert_eq!(
            scrubbed,
            vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x00, 0x10, 0xFF, 0xD9]
        );
    }

    #[test]
    fn jpeg_exif_stripper_handles_fill_bytes_and_standalone_markers() {
        // SOI + standalone RST0 (0xFF 0xD0) + TEM (0xFF 0x01) + fill bytes before APP1 EXIF
        // + COM (0xFF 0xFE) + DQT (0xFF 0xDB) + EOI
        let raw_jpeg = vec![
            0xFF, 0xD8, // SOI
            0xFF, 0xD0, // RST0 (standalone, no length)
            0xFF, 0x01, // TEM (standalone, no length)
            0xFF, 0xFF, 0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0x00,
            0x00, // APP1 with fill bytes
            0xFF, 0xFE, 0x00, 0x05, b'G', b'P', b'S', // COM
            0xFF, 0xDB, 0x00, 0x04, 0x00, 0x10, // DQT
            0xFF, 0xD9, // EOI
        ];
        let scrubbed = strip_jpeg_exif_in_ram(&raw_jpeg);
        assert_eq!(
            scrubbed,
            vec![
                0xFF, 0xD8, 0xFF, 0xD0, 0xFF, 0x01, 0xFF, 0xDB, 0x00, 0x04, 0x00, 0x10, 0xFF, 0xD9
            ]
        );
        assert!(!scrubbed.windows(4).any(|w| w == b"Exif"));
        assert!(!scrubbed.windows(3).any(|w| w == b"GPS"));
    }

    #[test]
    fn dane_nsec_indeterminate_fails_closed() {
        assert!(is_nsec_proof_absent(Proof::Secure));
        assert!(is_nsec_proof_absent(Proof::Insecure));
        assert!(
            !is_nsec_proof_absent(Proof::Indeterminate),
            "Proof::Indeterminate must fail closed (not treated as absent)"
        );
        assert!(
            !is_nsec_proof_absent(Proof::Bogus),
            "Proof::Bogus must fail closed"
        );

        assert!(is_nsec_proof_secure(Proof::Secure));
        assert!(!is_nsec_proof_secure(Proof::Insecure));
        assert!(!is_nsec_proof_secure(Proof::Indeterminate));
        assert!(!is_nsec_proof_secure(Proof::Bogus));
    }

    #[test]
    fn utc_date_header_always_ends_with_plus_0000() {
        let date = format_rfc5322_utc_now();
        assert!(date.ends_with(" +0000"));
    }

    #[test]
    fn outbound_ssrf_ip_filter_rejects_all_non_global_ranges() {
        let blocked = [
            "0.0.0.0",
            "0.255.255.255",
            "255.255.255.255",
            "::",
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.1.10",
            "::ffff:192.168.1.1",
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.16.4.10",
            "172.31.255.254",
            "192.168.0.1",
            "169.254.169.254",
            "fe80::1",
            "febf::1",
            "100.64.0.1",
            "100.64.1.10",
            "100.127.255.254",
            "198.18.0.1",
            "198.19.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "198.51.100.10",
            "203.0.113.5",
            "2001:db8::1",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "ff02::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "2002:7f00:1::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "1000::1",
            "4000::1",
            "8000::1",
            "2001:10::1",
            "2001:20::1",
            "3fff::1",
            "3fff:0fff::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap_or_else(|e| panic!("parse {raw}: {e}"));
            assert!(
                !is_public_routable_smtp_ip(ip),
                "expected non-global IP {raw} to be rejected"
            );
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9",
            "100.63.255.254",
            "100.128.0.1",
            "172.15.255.254",
            "172.32.0.1",
            "192.0.1.1",
            "198.17.255.254",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap_or_else(|e| panic!("parse {raw}: {e}"));
            assert!(
                is_public_routable_smtp_ip(ip),
                "expected public IP {raw} to be allowed"
            );
        }
    }

    fn test_der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 128 {
            out.push(len as u8);
        } else if len < 256 {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn build_test_ed25519_cert(
        subject_cn: &[u8],
        issuer_cn: &[u8],
        san_dns: Option<&[u8]>,
        is_ca: bool,
        not_before_utc: &[u8],
        not_after_utc: &[u8],
        subject_pk_bytes: &[u8; 32],
        signer_sk: &ed25519_dalek::SigningKey,
        serial: u8,
    ) -> CertificateDer<'static> {
        use ed25519_dalek::Signer;

        let alg_ed25519 = test_der_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]);
        let make_name = |cn: &[u8]| {
            let atv = test_der_tlv(
                0x30,
                &[
                    [0x06, 0x03, 0x55, 0x04, 0x03].as_slice(),
                    &test_der_tlv(0x0C, cn),
                ]
                .concat(),
            );
            test_der_tlv(0x30, &test_der_tlv(0x31, &atv))
        };
        let issuer_name = make_name(issuer_cn);
        let subject_name = make_name(subject_cn);
        let validity = test_der_tlv(
            0x30,
            &[
                test_der_tlv(0x17, not_before_utc),
                test_der_tlv(0x17, not_after_utc),
            ]
            .concat(),
        );
        let mut spki_bits = vec![0x00];
        spki_bits.extend_from_slice(subject_pk_bytes);
        let spki = test_der_tlv(
            0x30,
            &[alg_ed25519.clone(), test_der_tlv(0x03, &spki_bits)].concat(),
        );

        let mut ext_items = Vec::new();
        let bc_val = if is_ca {
            test_der_tlv(0x30, &[0x01, 0x01, 0xFF])
        } else {
            test_der_tlv(0x30, &[])
        };
        let bc_ext = test_der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1D, 0x13][..],
                &[0x01, 0x01, 0xFF][..],
                &test_der_tlv(0x04, &bc_val),
            ]
            .concat(),
        );
        ext_items.extend_from_slice(&bc_ext);

        let ku_bits = if is_ca {
            test_der_tlv(0x03, &[0x02, 0x04])
        } else {
            test_der_tlv(0x03, &[0x07, 0x80])
        };
        let ku_ext = test_der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1D, 0x0F][..],
                &[0x01, 0x01, 0xFF][..],
                &test_der_tlv(0x04, &ku_bits),
            ]
            .concat(),
        );
        ext_items.extend_from_slice(&ku_ext);

        if let Some(dns_name) = san_dns {
            let san_seq = test_der_tlv(0x30, &test_der_tlv(0x82, dns_name));
            let san_ext = test_der_tlv(
                0x30,
                &[
                    &[0x06, 0x03, 0x55, 0x1D, 0x11][..],
                    &test_der_tlv(0x04, &san_seq),
                ]
                .concat(),
            );
            ext_items.extend_from_slice(&san_ext);
        }

        let exts = test_der_tlv(0xA3, &test_der_tlv(0x30, &ext_items));
        let tbs_body = [
            test_der_tlv(0xA0, &[0x02, 0x01, 0x02]),
            vec![0x02, 0x01, serial],
            alg_ed25519.clone(),
            issuer_name,
            validity,
            subject_name,
            spki,
            exts,
        ]
        .concat();
        let tbs = test_der_tlv(0x30, &tbs_body);
        let sig = signer_sk.sign(&tbs).to_bytes();
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(&sig);

        CertificateDer::from(test_der_tlv(
            0x30,
            &[tbs, alg_ed25519, test_der_tlv(0x03, &sig_bits)].concat(),
        ))
    }

    #[test]
    fn dane_ta_usage_2_checks_chain_ca_and_san() {
        use ed25519_dalek::SigningKey as EdSigningKey;
        use hickory_resolver::proto::rr::rdata::tlsa::{CertUsage, Matching, Selector};

        let ta_sk = EdSigningKey::from_bytes(&[0x11u8; 32]);
        let ta_pk = ta_sk.verifying_key().to_bytes();
        let ta_cert = build_test_ed25519_cert(
            b"Elektrine DANE Test TA",
            b"Elektrine DANE Test TA",
            None,
            true,
            b"250101000000Z",
            b"350101000000Z",
            &ta_pk,
            &ta_sk,
            1,
        );
        assert!(cert_has_basic_constraints_ca_true(ta_cert.as_ref()));

        let leaf_sk = EdSigningKey::from_bytes(&[0x22u8; 32]);
        let leaf_pk = leaf_sk.verifying_key().to_bytes();
        let valid_leaf = build_test_ed25519_cert(
            b"mx.remote.example",
            b"Elektrine DANE Test TA",
            Some(b"mx.remote.example"),
            false,
            b"250101000000Z",
            b"350101000000Z",
            &leaf_pk,
            &ta_sk,
            2,
        );
        assert!(!cert_has_basic_constraints_ca_true(valid_leaf.as_ref()));

        let attacker_sk = EdSigningKey::from_bytes(&[0x33u8; 32]);
        let attacker_pk = attacker_sk.verifying_key().to_bytes();
        let self_signed_attacker_leaf = build_test_ed25519_cert(
            b"mx.remote.example",
            b"mx.remote.example",
            Some(b"mx.remote.example"),
            false,
            b"250101000000Z",
            b"350101000000Z",
            &attacker_pk,
            &attacker_sk,
            3,
        );

        let wrong_san_leaf = build_test_ed25519_cert(
            b"other.remote.example",
            b"Elektrine DANE Test TA",
            Some(b"other.remote.example"),
            false,
            b"250101000000Z",
            b"350101000000Z",
            &leaf_pk,
            &ta_sk,
            4,
        );

        let expired_leaf = build_test_ed25519_cert(
            b"mx.remote.example",
            b"Elektrine DANE Test TA",
            Some(b"mx.remote.example"),
            false,
            b"200101000000Z",
            b"210101000000Z",
            &leaf_pk,
            &ta_sk,
            5,
        );

        let non_ca_sk = EdSigningKey::from_bytes(&[0x44u8; 32]);
        let non_ca_pk = non_ca_sk.verifying_key().to_bytes();
        let non_ca_ta = build_test_ed25519_cert(
            b"Not A CA",
            b"Not A CA",
            None,
            false,
            b"250101000000Z",
            b"350101000000Z",
            &non_ca_pk,
            &non_ca_sk,
            6,
        );
        let leaf_from_non_ca = build_test_ed25519_cert(
            b"mx.remote.example",
            b"Not A CA",
            Some(b"mx.remote.example"),
            false,
            b"250101000000Z",
            b"350101000000Z",
            &leaf_pk,
            &non_ca_sk,
            7,
        );

        let ta_spki = extract_der_spki_slice(ta_cert.as_ref()).expect("extract TA SPKI");
        let tlsa_2_1_1 = TLSA::new(
            CertUsage::DaneTa,
            Selector::Spki,
            Matching::Sha256,
            Sha256::digest(ta_spki).to_vec(),
        );
        let tlsa_2_0_2 = TLSA::new(
            CertUsage::DaneTa,
            Selector::Full,
            Matching::Sha512,
            Sha512::digest(ta_cert.as_ref()).to_vec(),
        );

        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki_fallback =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();

        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_794_960_000));
        let server_name = ServerName::try_from("mx.remote.example").unwrap();

        for tlsa in [tlsa_2_1_1, tlsa_2_0_2] {
            verify_dane_tlsa_server_cert(
                std::slice::from_ref(&tlsa),
                &webpki_fallback,
                &valid_leaf,
                std::slice::from_ref(&ta_cert),
                &server_name,
                &[],
                now,
            )
            .expect("genuine TA-signed leaf with matching SAN must pass DANE-TA");

            assert!(
                verify_dane_tlsa_server_cert(
                    std::slice::from_ref(&tlsa),
                    &webpki_fallback,
                    &self_signed_attacker_leaf,
                    std::slice::from_ref(&ta_cert),
                    &server_name,
                    &[],
                    now,
                )
                .is_err(),
                "attacker self-signed leaf appending genuine TA intermediate must be rejected"
            );

            assert!(
                verify_dane_tlsa_server_cert(
                    std::slice::from_ref(&tlsa),
                    &webpki_fallback,
                    &wrong_san_leaf,
                    std::slice::from_ref(&ta_cert),
                    &server_name,
                    &[],
                    now,
                )
                .is_err(),
                "TA-signed leaf with mismatched SAN must be rejected"
            );

            assert!(
                verify_dane_tlsa_server_cert(
                    std::slice::from_ref(&tlsa),
                    &webpki_fallback,
                    &expired_leaf,
                    std::slice::from_ref(&ta_cert),
                    &server_name,
                    &[],
                    now,
                )
                .is_err(),
                "expired TA-signed leaf must be rejected"
            );
        }

        let non_ca_tlsa = TLSA::new(
            CertUsage::DaneTa,
            Selector::Full,
            Matching::Sha256,
            Sha256::digest(non_ca_ta.as_ref()).to_vec(),
        );
        assert!(
            verify_dane_tlsa_server_cert(
                &[non_ca_tlsa],
                &webpki_fallback,
                &leaf_from_non_ca,
                std::slice::from_ref(&non_ca_ta),
                &server_name,
                &[],
                now,
            )
            .is_err(),
            "CA=FALSE certificate must never be accepted as a DANE-TA trust anchor"
        );
    }

    #[test]
    fn dot_stuffing_neutralizes_bare_cr_smtp_smuggling() {
        let smuggle = b"Subject: test\r\n\r\nhello\r.\r\nMAIL FROM:<spoof>";
        let wire = build_dot_stuffed_smtp_data(smuggle);
        assert_eq!(
            &wire[..],
            b"Subject: test\r\n\r\nhello\r\n..\r\nMAIL FROM:<spoof>\r\n.\r\n"
        );
        for i in 0..wire.len() {
            if wire[i] == b'\r' {
                assert_eq!(wire.get(i + 1), Some(&b'\n'), "bare CR leaked at byte {i}");
            }
        }
    }
}
