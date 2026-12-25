use std::fs;
use std::path::{Path, PathBuf};

use data_encoding::BASE64;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use zeroize::Zeroizing;

use crate::attest::{sha256_hex, spki_sha256_from_pem};

pub const ENCLAVE_KEY_FILE: &str = "platform-enclave.key.pem";
pub const ENCLAVE_FULLCHAIN_FILE: &str = "platform-enclave.fullchain.pem";
pub const RENEW_BEFORE_EXPIRY_SECS: u64 = 30 * 86_400;
const MIN_ACCEPTABLE_VALIDITY_SECS: u64 = 3600;

/// Enclave-only ECDSA P-256 TLS key material held strictly in tmpfs/RAM for the
/// edge UKI's platform domain (`elektrine.com` + `*.elektrine.com`). Only the
/// public RFC 2986 PKCS#10 CSR leaves RAM to be signed by the control plane's
/// persisted ACME account (for example Google Trust Services).
#[derive(Debug, Clone)]
pub struct EdgeEnclaveTls {
    pub domain: String,
    pub key_path: PathBuf,
    pub fullchain_path: PathBuf,
    pub spki_sha256: String,
    pub csr_pem: String,
}

impl EdgeEnclaveTls {
    pub fn load_or_generate(cert_dir: &Path, raw_domain: &str) -> Result<Self, String> {
        let domain = validate_platform_domain(raw_domain)?;
        fs::create_dir_all(cert_dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(cert_dir, fs::Permissions::from_mode(0o750))
                .map_err(|e| e.to_string())?;
        }

        // Purge any legacy synced shared key/cert material from RAM.
        let _ = fs::remove_file(cert_dir.join("key.pem"));
        let _ = fs::remove_file(cert_dir.join("fullchain.pem"));

        let key_path = cert_dir.join(ENCLAVE_KEY_FILE);
        let fullchain_path = cert_dir.join(ENCLAVE_FULLCHAIN_FILE);
        let rng = SystemRandom::new();

        let (keypair, pkcs8_der_opt): (EcdsaKeyPair, Option<Zeroizing<Vec<u8>>>) =
            match fs::read_to_string(&key_path)
                .ok()
                .and_then(|pem| decode_pkcs8_pem(&pem))
                .and_then(|der| {
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng).ok()
                }) {
                Some(existing) => (existing, None),
                None => {
                    let doc =
                        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                            .map_err(|_| "failed to generate enclave P-256 keypair".to_string())?;
                    let der = Zeroizing::new(doc.as_ref().to_vec());
                    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng)
                        .map_err(|_| "failed to parse generated enclave P-256 keypair".to_string())?;
                    (kp, Some(der))
                }
            };

        if let Some(der) = pkcs8_der_opt {
            let key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &der));
            atomic_write(&key_path, key_pem.as_bytes(), 0o640)?;
        }

        let spki_der = build_p256_spki_der(keypair.public_key().as_ref())?;
        let spki_sha256 = sha256_hex(&spki_der);
        let wildcard = format!("*.{domain}");
        let csr_der = build_pkcs10_csr_der(&domain, &[&domain, &wildcard], &keypair, &spki_der, &rng)?;
        let csr_pem = encode_pem("CERTIFICATE REQUEST", &csr_der);

        Ok(Self {
            domain,
            key_path,
            fullchain_path,
            spki_sha256,
            csr_pem,
        })
    }

    /// Checks whether an already-installed `platform-enclave.fullchain.pem`
    /// matches this enclave key's SPKI and returns its `notAfter` Unix timestamp.
    pub fn check_existing_cert(&self, now_unix: u64) -> Option<u64> {
        let pem = fs::read_to_string(&self.fullchain_path).ok()?;
        let not_after = self.validate_signed_fullchain(&pem, now_unix).ok()?;
        Some(not_after)
    }

    /// Returns true when no valid signed cert exists yet or fewer than
    /// `RENEW_BEFORE_EXPIRY_SECS` remain before expiration.
    pub fn needs_renewal(&self, now_unix: u64) -> bool {
        match self.check_existing_cert(now_unix) {
            Some(not_after) => not_after <= now_unix.saturating_add(RENEW_BEFORE_EXPIRY_SECS),
            None => true,
        }
    }

    /// Verifies that `fullchain_pem` contains a leaf certificate matching this
    /// enclave key's exact SPKI SHA-256 and is not expired.
    pub fn validate_signed_fullchain(
        &self,
        fullchain_pem: &str,
        now_unix: u64,
    ) -> Result<u64, String> {
        let trimmed = fullchain_pem.trim();
        if trimmed.is_empty() {
            return Err("empty fullchain PEM".to_string());
        }
        let leaf_spki = spki_sha256_from_pem(trimmed)
            .ok_or_else(|| "could not extract leaf SPKI from signed fullchain".to_string())?;
        if !leaf_spki.eq_ignore_ascii_case(&self.spki_sha256) {
            return Err(format!(
                "signed leaf SPKI mismatch (expected {}, got {leaf_spki})",
                self.spki_sha256
            ));
        }
        let not_after = parse_leaf_not_after_unix(trimmed)
            .ok_or_else(|| "could not parse leaf certificate notAfter".to_string())?;
        if not_after <= now_unix.saturating_add(MIN_ACCEPTABLE_VALIDITY_SECS) {
            return Err(format!(
                "signed leaf certificate expired or expiring too soon (not_after={not_after}, now={now_unix})"
            ));
        }
        Ok(not_after)
    }

    /// Validates `fullchain_pem`, writes it alongside `acme-leaf.crt`, and
    /// writes `platform-tls.caddy` pointing Caddy at the RAM-only key and signed
    /// fullchain so systemd's `PathChanged` unit reloads Caddy automatically.
    pub fn install_signed_fullchain(
        &self,
        cert_dir: &Path,
        fullchain_pem: &str,
        now_unix: u64,
    ) -> Result<u64, String> {
        let not_after = self.validate_signed_fullchain(fullchain_pem, now_unix)?;
        let normalized = format!("{}\n", fullchain_pem.trim());
        atomic_write(&self.fullchain_path, normalized.as_bytes(), 0o644)?;
        atomic_write(&cert_dir.join("acme-leaf.crt"), normalized.as_bytes(), 0o644)?;
        self.write_caddy_snippet(cert_dir, &normalized)?;
        Ok(not_after)
    }

    pub fn write_caddy_snippet(&self, cert_dir: &Path, fullchain_pem: &str) -> Result<(), String> {
        let cert_tag = &sha256_hex(fullchain_pem.as_bytes())[..16];
        let caddy_path = cert_dir.join("platform-tls.caddy");
        let fullchain_str = self.fullchain_path.display();
        let key_str = self.key_path.display();
        let domain = &self.domain;
        let snippet = format!(
            "# enclave-csr-cert-sha256: {cert_tag}\n\
https://{domain}:18443, https://*.{domain}:18443 {{\n\
  bind 127.0.0.1\n\
  tls {fullchain_str} {key_str}\n\
  log {{\n\
    output discard\n\
  }}\n\
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*\n\
  respond @internal_edge 403\n\
  reverse_proxy 127.0.0.1:18082 {{\n\
    header_up Host {{host}}\n\
    header_up X-Forwarded-Proto https\n\
    header_up X-Elektrine-Edge-Local-Port {{remote_port}}\n\
    header_up X-Elektrine-Edge-Local-Proto {{http.request.proto}}\n\
    header_up -X-Elektrine-Edge-Proxy\n\
    header_up -X-Elektrine-Edge-Source\n\
    header_up -X-Elektrine-Edge-Source-Auth\n\
  }}\n\
}}\n"
        );
        if fs::read(&caddy_path).ok().as_deref() == Some(snippet.as_bytes()) {
            return Ok(());
        }
        atomic_write(&caddy_path, snippet.as_bytes(), 0o644)
    }
}

fn validate_platform_domain(raw_domain: &str) -> Result<String, String> {
    let domain = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || !matches!(
            domain.as_str(),
            "elektrine.com" | "elektrine.net" | "elektrine.org"
        )
        || domain.bytes().any(|b| {
            !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        })
    {
        return Err("invalid platform cert domain".to_string());
    }
    Ok(domain)
}

fn decode_pkcs8_pem(pem: &str) -> Option<Zeroizing<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    let start = pem.find(BEGIN)? + BEGIN.len();
    let rest = &pem[start..];
    let end = rest.find(END)?;
    let b64: String = rest[..end].chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64.decode(b64.as_bytes()).ok().map(Zeroizing::new)
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = BASE64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| "atomic_write path missing parent".to_string())?;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "atomic_write path missing filename".to_string())?;
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("getrandom failed: {e}"))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp = parent.join(format!(".{base_name}.tmp.{suffix}"));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .map_err(|e| e.to_string())?
    };
    #[cfg(not(unix))]
    let mut file = {
        let _ = mode;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?
    };

    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&tmp);
            return Err(err.to_string());
        }
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    Ok(())
}

// --- Minimal DER encoders for P-256 SPKI and RFC 2986 multi-SAN PKCS#10 CSR ---

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + value.len());
    out.push(tag);
    out.extend_from_slice(&der_len(value.len()));
    out.extend_from_slice(value);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub(crate) fn build_p256_spki_der(uncompressed_pub: &[u8]) -> Result<Vec<u8>, String> {
    if uncompressed_pub.len() != 65 || uncompressed_pub[0] != 0x04 {
        return Err("expected 65-byte uncompressed P-256 public key".to_string());
    }
    // id-ecPublicKey (1.2.840.10045.2.1) + secp256r1 (1.2.840.10045.3.1.7)
    let alg = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    Ok(der_seq(&[alg, der_bit_string(uncompressed_pub)]))
}

pub(crate) fn build_pkcs10_csr_cri_der(
    cn: &str,
    san_dns_names: &[&str],
    spki_der: &[u8],
) -> Vec<u8> {
    let version = der_tlv(0x02, &[0x00]);
    let cn_atv = der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0C, cn.as_bytes()),
    ]);
    let subject = der_seq(&[der_tlv(0x31, &cn_atv)]);

    let san_entries: Vec<Vec<u8>> = san_dns_names
        .iter()
        .map(|name| der_tlv(0x82, name.as_bytes()))
        .collect();
    let ext_san = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x11]),
        der_tlv(0x04, &der_seq(&san_entries)),
    ]);
    // extensionRequest (1.2.840.113549.1.9.14)
    let ext_req_attr = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E]),
        der_tlv(0x31, &der_seq(&[ext_san])),
    ]);
    let attributes = der_tlv(0xA0, &ext_req_attr);

    der_seq(&[version, subject, spki_der.to_vec(), attributes])
}

pub(crate) fn assemble_pkcs10_p256_csr_pem(cri_der: &[u8], sig_der: &[u8]) -> String {
    // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let csr_der = der_seq(&[cri_der.to_vec(), sig_alg, der_bit_string(sig_der)]);
    encode_pem("CERTIFICATE REQUEST", &csr_der)
}

fn build_pkcs10_csr_der(
    cn: &str,
    san_dns_names: &[&str],
    keypair: &EcdsaKeyPair,
    spki_der: &[u8],
    rng: &SystemRandom,
) -> Result<Vec<u8>, String> {
    let cri = build_pkcs10_csr_cri_der(cn, san_dns_names, spki_der);
    // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let sig = keypair
        .sign(rng, &cri)
        .map_err(|_| "failed to sign enclave PKCS#10 CSR".to_string())?;

    Ok(der_seq(&[cri, sig_alg, der_bit_string(sig.as_ref())]))
}

// --- Minimal X.509 leaf `notAfter` parser (UTCTime and GeneralizedTime) ---

pub fn parse_leaf_not_after_unix(pem: &str) -> Option<u64> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(BEGIN)? + BEGIN.len();
    let rest = &pem[start..];
    let end = rest.find(END)?;
    let b64: String = rest[..end].chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = BASE64.decode(b64.as_bytes()).ok()?;
    parse_cert_der_not_after_unix(&der)
}

fn parse_cert_der_not_after_unix(der: &[u8]) -> Option<u64> {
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
    // Skip serialNumber, signature, issuer
    for _ in 0..3 {
        let (_, _, rest) = parse_der_tlv(tbs)?;
        tbs = rest;
    }
    // Validity SEQUENCE { notBefore, notAfter }
    let (val_tag, validity, _) = parse_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (_, _, rest) = parse_der_tlv(validity)?;
    let (not_after_tag, not_after_val, _) = parse_der_tlv(rest)?;
    let ts_str = std::str::from_utf8(not_after_val).ok()?;
    match not_after_tag {
        0x17 => parse_asn1_utctime(ts_str),
        0x18 => parse_asn1_generalized_time(ts_str),
        _ => None,
    }
}

fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let len_byte = *input.get(1)?;
    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let count = (len_byte & 0x7F) as usize;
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

fn parse_asn1_utctime(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 13 || b[12] != b'Z' {
        return None;
    }
    let yy: i64 = std::str::from_utf8(&b[0..2]).ok()?.parse().ok()?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month: u32 = std::str::from_utf8(&b[2..4]).ok()?.parse().ok()?;
    let day: u32 = std::str::from_utf8(&b[4..6]).ok()?.parse().ok()?;
    let hour: u64 = std::str::from_utf8(&b[6..8]).ok()?.parse().ok()?;
    let minute: u64 = std::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    let second: u64 = std::str::from_utf8(&b[10..12]).ok()?.parse().ok()?;
    ymdhms_to_unix(year, month, day, hour, minute, second)
}

fn parse_asn1_generalized_time(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 15 || b[14] != b'Z' {
        return None;
    }
    let year: i64 = std::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let month: u32 = std::str::from_utf8(&b[4..6]).ok()?.parse().ok()?;
    let day: u32 = std::str::from_utf8(&b[6..8]).ok()?.parse().ok()?;
    let hour: u64 = std::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    let minute: u64 = std::str::from_utf8(&b[10..12]).ok()?.parse().ok()?;
    let second: u64 = std::str::from_utf8(&b[12..14]).ok()?.parse().ok()?;
    ymdhms_to_unix(year, month, day, hour, minute, second)
}

fn ymdhms_to_unix(
    year: i64,
    month: u32,
    day: u32,
    hour: u64,
    minute: u64,
    second: u64,
) -> Option<u64> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + minute * 60 + second.min(59))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[test]
    fn generates_and_reloads_enclave_p256_key_and_verifiable_wildcard_csr() {
        let tmp = std::env::temp_dir().join(format!(
            "elektrine-edge-enclave-tls-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&tmp).unwrap();
        // Legacy shared files must be purged.
        fs::write(tmp.join("key.pem"), "legacy").unwrap();
        fs::write(tmp.join("fullchain.pem"), "legacy").unwrap();

        let first = EdgeEnclaveTls::load_or_generate(&tmp, "elektrine.com").unwrap();
        assert!(!tmp.join("key.pem").exists());
        assert!(!tmp.join("fullchain.pem").exists());
        assert!(tmp.join(ENCLAVE_KEY_FILE).exists());
        assert_eq!(first.spki_sha256.len(), 64);
        assert!(first.csr_pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));

        // Reloading reuses the exact same key and SPKI.
        let reloaded = EdgeEnclaveTls::load_or_generate(&tmp, "elektrine.com").unwrap();
        assert_eq!(reloaded.spki_sha256, first.spki_sha256);

        // Verify CSR signature, CN, and both SANs via openssl when installed.
        if let Ok(mut child) = Command::new("openssl")
            .args(["req", "-verify", "-text", "-noout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(first.csr_pem.as_bytes());
            }
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "openssl req -verify failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let txt = String::from_utf8_lossy(&out.stdout);
            assert!(txt.contains("DNS:elektrine.com"), "missing apex SAN: {txt}");
            assert!(
                txt.contains("DNS:*.elektrine.com"),
                "missing wildcard SAN: {txt}"
            );
        }

        // Self-sign the enclave CSR with openssl to verify install + SPKI + notAfter + Caddy snippet.
        let csr_file = tmp.join("test.csr");
        let cert_file = tmp.join("test.crt");
        fs::write(&csr_file, &first.csr_pem).unwrap();
        if Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-in",
                csr_file.to_str().unwrap(),
                "-signkey",
                first.key_path.to_str().unwrap(),
                "-days",
                "90",
                "-out",
                cert_file.to_str().unwrap(),
            ])
            .status()
            .is_ok_and(|s| s.success())
        {
            let signed_pem = fs::read_to_string(&cert_file).unwrap();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let not_after = first.install_signed_fullchain(&tmp, &signed_pem, now).unwrap();
            assert!(not_after > now + 80 * 86_400);
            assert!(!first.needs_renewal(now));
            assert!(first.needs_renewal(not_after - 10 * 86_400));

            let caddy = fs::read_to_string(tmp.join("platform-tls.caddy")).unwrap();
            assert!(caddy.contains("https://elektrine.com:18443, https://*.elektrine.com:18443"));
            assert!(caddy.contains("platform-enclave.fullchain.pem"));
            assert!(caddy.contains("platform-enclave.key.pem"));
            assert!(!caddy.contains("issuer acme"));

            // Another key's cert must be rejected with SPKI mismatch.
            let tmp2 = std::env::temp_dir().join(format!(
                "elektrine-edge-enclave-tls-other-{}",
                uuid::Uuid::new_v4()
            ));
            let other = EdgeEnclaveTls::load_or_generate(&tmp2, "elektrine.com").unwrap();
            assert!(other.install_signed_fullchain(&tmp2, &signed_pem, now).is_err());
            let _ = fs::remove_dir_all(&tmp2);
        }

        assert!(EdgeEnclaveTls::load_or_generate(&tmp, "evil.example").is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_utctime_and_generalized_time() {
        assert_eq!(parse_asn1_utctime("270316085729Z"), Some(1_805_187_449));
        assert_eq!(
            parse_asn1_generalized_time("20270316085729Z"),
            Some(1_805_187_449)
        );
        assert_eq!(parse_asn1_utctime("bad"), None);
    }
}
