//! Enclave-exclusive MX TLS identity and DANE `TLSA 3 1 1` SPKI binding.
//!
//! Generates an ECDSA P-384 (CNSA 2.0) TLS private key strictly inside TEE RAM
//! (never shared with any host wildcard certificate), optionally seals the PKCS#8
//! private key with XChaCha20-Poly1305 so the pinned DANE `TLSA 3 1 1` key
//! survives UKI reboots, and mints a standards-compliant X.509 v3 certificate
//! for `mx_hostname` with `subjectAltName = DNS:<mx_hostname>`.
//!
//! Also provides `spki_sha256_hex` to extract the exact `TLSA 3 1 1`
//! `SHA-256(SubjectPublicKeyInfo)` digest from any X.509 leaf certificate.

use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::{BASE64, HEXLOWER};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const LEGACY_SEAL_MAGIC_P256: &[u8; 8] = b"ELKMTX01";
const SEAL_MAGIC: &[u8; 8] = b"ELKMTX02";
const CERT_VALIDITY_SECS: u64 = 365 * 24 * 60 * 60;

pub struct EnclaveTlsMaterial {
    pub certs: Vec<CertificateDer<'static>>,
    pub priv_key: PrivateKeyDer<'static>,
    pub spki_sha256_hex: String,
    pub csr_pem: String,
    pub enclave_generated: bool,
}

/// Live hot-swappable `ResolvesServerCert` backed by the enclave-only private
/// key. Allows installing a freshly issued ACME CA-signed certificate chain
/// (`POST /api/v1/tls/cert`) whose leaf SPKI matches the enclave key without
/// restarting `mta-inbound` or exposing the private key outside TEE RAM.
#[derive(Debug)]
pub struct DynamicEnclaveCertResolver {
    active: RwLock<Arc<CertifiedKey>>,
    persist_lock: std::sync::Mutex<()>,
    signing_key: Arc<dyn rustls::sign::SigningKey>,
    spki_sha256_hex: String,
    cert_out_path: Option<PathBuf>,
}

impl DynamicEnclaveCertResolver {
    pub fn new(
        initial_certs: Vec<CertificateDer<'static>>,
        priv_key: PrivateKeyDer<'static>,
        spki_sha256_hex: String,
        cert_out_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&priv_key)
            .map_err(|e| format!("unsupported enclave signing key: {e}"))?;
        let certified = Arc::new(CertifiedKey::new(initial_certs, Arc::clone(&signing_key)));
        Ok(Self {
            active: RwLock::new(certified),
            persist_lock: std::sync::Mutex::new(()),
            signing_key,
            spki_sha256_hex,
            cert_out_path,
        })
    }

    pub fn spki_sha256_hex(&self) -> &str {
        &self.spki_sha256_hex
    }

    pub fn active_certified_key(&self) -> Arc<CertifiedKey> {
        self.active
            .read()
            .map(|g| Arc::clone(&*g))
            .unwrap_or_else(|e| Arc::clone(&*e.into_inner()))
    }

    pub fn active_cert_count(&self) -> usize {
        self.active.read().map(|ck| ck.cert.len()).unwrap_or(0)
    }

    /// Returns `true` when the active leaf certificate is self-signed or
    /// expires within 30 days of `now_unix` (requiring ACME CSR signing).
    pub fn needs_ca_cert_renewal(&self, now_unix: u64) -> bool {
        let ck = self.active_certified_key();
        let Some(leaf) = ck.cert.first() else {
            return true;
        };
        match extract_der_cert_renewal_info(leaf.as_ref()) {
            Ok((is_ca_signed, not_after_unix)) => {
                !is_ca_signed || not_after_unix <= now_unix.saturating_add(30 * 86_400)
            }
            Err(_) => true,
        }
    }

    /// Validates a PEM certificate chain against the enclave key's pinned SPKI,
    /// atomically hot-swaps the active `CertifiedKey`, and optionally persists
    /// the public fullchain to `cert_out_path` so it survives UKI reboots.
    pub fn install_ca_chain_pem(&self, fullchain_pem: &str) -> Result<usize, String> {
        let trimmed = fullchain_pem.trim();
        if trimmed.is_empty() {
            return Err("empty certificate chain PEM".to_string());
        }
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_reader_iter(&mut BufReader::new(trimmed.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("invalid certificate PEM: {e}"))?;
        if certs.is_empty() {
            return Err("no certificates found in PEM".to_string());
        }
        let leaf_spki = extract_der_spki_sha256_hex(certs[0].as_ref())?;
        if leaf_spki != self.spki_sha256_hex {
            return Err("certificate leaf SPKI does not match enclave TLS key".to_string());
        }
        let count = certs.len();
        let next = Arc::new(CertifiedKey::new(certs, Arc::clone(&self.signing_key)));
        let _persist_guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut guard = self
                .active
                .write()
                .map_err(|_| "cert resolver lock poisoned".to_string())?;
            *guard = next;
        }
        if let Some(ref path) = self.cert_out_path
            && let Err(err) = write_public_atomic(path, trimmed.as_bytes())
        {
            eprintln!(
                "WARN: installed enclave CA chain in RAM, but failed to persist to {}: {err}",
                path.display()
            );
        }
        Ok(count)
    }
}

impl ResolvesServerCert for DynamicEnclaveCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.active.read().ok().map(|guard| Arc::clone(&guard))
    }
}

/// Generates (or unseals from `seal_path`) an enclave-exclusive ECDSA P-384
/// private key inside TEE RAM and builds a DANE-EE (`TLSA 3 1 1`) X.509 v3
/// certificate for `mx_hostname`.
///
/// Legacy `ELKMTX01` (ECDSA P-256) sealed blobs are authenticated against
/// `seal_key` first (still failing closed on wrong key) and then transparently
/// rotated in place to a fresh sealed `ELKMTX02` ECDSA P-384 key.
///
/// If `optional_ca_chain` is provided and its leaf SPKI matches the enclave
/// keypair, that CA-signed chain is served while keeping the enclave-exclusive
/// private key.
pub fn load_or_generate_enclave_tls(
    mx_hostname: &str,
    seal_path: Option<&Path>,
    seal_key: Option<&[u8; 32]>,
    optional_ca_chain: Option<Vec<CertificateDer<'static>>>,
) -> Result<EnclaveTlsMaterial, String> {
    let clean_host = mx_hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean_host.is_empty() || clean_host.len() > 253 {
        return Err("invalid mx_hostname for enclave TLS".to_string());
    }

    let rng = SystemRandom::new();
    let pkcs8_der: Zeroizing<Vec<u8>> = match (seal_path, seal_key) {
        (Some(path), Some(key)) if path.exists() => {
            let blob = fs::read(path)
                .map_err(|e| format!("failed to read sealed enclave MX TLS key: {e}"))?;
            if blob.len() >= LEGACY_SEAL_MAGIC_P256.len()
                && &blob[..LEGACY_SEAL_MAGIC_P256.len()] == LEGACY_SEAL_MAGIC_P256
            {
                let _ = unseal_pkcs8_with_magic(&blob, key, LEGACY_SEAL_MAGIC_P256)?;
                eprintln!(
                    "INFO: rotating legacy ECDSA P-256 enclave MX TLS key to ECDSA P-384 ({})",
                    path.display()
                );
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                    .map_err(|_| "failed to generate enclave P-384 MX TLS key".to_string())?;
                let bytes = Zeroizing::new(doc.as_ref().to_vec());
                let sealed = seal_pkcs8(&bytes, key)?;
                if let Err(err) = write_atomic(path, &sealed) {
                    eprintln!(
                        "WARN: keeping enclave P-384 MX TLS key in RAM only (failed to seal to {}): {err}",
                        path.display()
                    );
                }
                bytes
            } else {
                unseal_pkcs8(&blob, key)?
            }
        }
        (Some(path), Some(key)) => {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                .map_err(|_| "failed to generate enclave P-384 MX TLS key".to_string())?;
            let bytes = Zeroizing::new(doc.as_ref().to_vec());
            let sealed = seal_pkcs8(&bytes, key)?;
            if let Err(err) = write_atomic(path, &sealed) {
                eprintln!(
                    "WARN: keeping enclave P-384 MX TLS key in RAM only (failed to seal to {}): {err}",
                    path.display()
                );
            }
            bytes
        }
        _ => {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                .map_err(|_| "failed to generate enclave P-384 MX TLS key".to_string())?;
            Zeroizing::new(doc.as_ref().to_vec())
        }
    };

    let keypair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8_der.as_slice(), &rng)
            .map_err(|_| "invalid enclave P-384 PKCS#8 private key".to_string())?;

    let spki_der = build_p384_spki_der(keypair.public_key().as_ref())?;
    let spki_sha256_hex = HEXLOWER.encode(&Sha256::digest(&spki_der));
    let csr_der = build_pkcs10_csr_der(&clean_host, &keypair, &spki_der, &rng)?;
    let csr_pem = encode_csr_pem(&csr_der);

    let certs = if let Some(chain) = optional_ca_chain
        && let Some(leaf) = chain.first()
        && extract_der_spki_sha256_hex(leaf.as_ref()).ok().as_deref()
            == Some(spki_sha256_hex.as_str())
    {
        chain
    } else {
        let cert_der = build_self_signed_x509_v3(&clean_host, &keypair, &spki_der, &rng)?;
        // Self-check that the minted leaf cert's SPKI matches our computed digest bit-for-bit.
        let extracted = extract_der_spki_sha256_hex(&cert_der)?;
        if extracted != spki_sha256_hex {
            return Err("self-signed enclave cert SPKI mismatch".to_string());
        }
        vec![CertificateDer::from(cert_der)]
    };

    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()));

    Ok(EnclaveTlsMaterial {
        certs,
        priv_key,
        spki_sha256_hex,
        csr_pem,
        enclave_generated: true,
    })
}

/// Extracts the exact DER `SubjectPublicKeyInfo` slice from an X.509 certificate
/// and returns its lowercase hex SHA-256 digest (`TLSA 3 1 1` association data).
pub fn extract_der_spki_sha256_hex(cert_der: &[u8]) -> Result<String, String> {
    let spki = extract_der_spki_slice(cert_der)?;
    Ok(HEXLOWER.encode(&Sha256::digest(spki)))
}

/// Extracts `(is_ca_signed, not_after_unix)` from a DER-encoded X.509 cert.
/// `is_ca_signed` is `true` when `issuer != subject` in the `TBSCertificate`.
pub fn extract_der_cert_renewal_info(cert_der: &[u8]) -> Result<(bool, u64), String> {
    let (_, cert_body) = read_der_tlv(cert_der, 0x30)?;
    let (_, tbs_body) = read_der_tlv(cert_body, 0x30)?;

    let mut cur = tbs_body;
    // Optional explicit [0] version
    if cur.first() == Some(&0xA0) {
        let (next, _) = read_der_tlv(cur, 0xA0)?;
        cur = next;
    }
    // serialNumber (INTEGER)
    let (cur, _) = read_der_tlv(cur, 0x02)?;
    // signature (AlgorithmIdentifier SEQUENCE)
    let (cur, _) = read_der_tlv(cur, 0x30)?;
    // issuer (Name SEQUENCE)
    let (cur, issuer) = read_der_tlv(cur, 0x30)?;
    // validity (Validity SEQUENCE)
    let (cur, validity) = read_der_tlv(cur, 0x30)?;
    // subject (Name SEQUENCE)
    let (_, subject) = read_der_tlv(cur, 0x30)?;

    // Validity ::= SEQUENCE { notBefore Time, notAfter Time }
    let (after_nb, _) = read_der_time_tlv(validity)?;
    let (_, not_after_unix) = read_der_time_tlv(after_nb)?;
    let is_ca_signed = !issuer.is_empty() && issuer != subject;
    Ok((is_ca_signed, not_after_unix))
}

fn read_der_time_tlv(input: &[u8]) -> Result<(&[u8], u64), String> {
    if input.len() < 2 {
        return Err("truncated DER time".to_string());
    }
    let tag = input[0];
    let (rest, val) = read_der_tlv(input, tag)?;
    let s = std::str::from_utf8(val).map_err(|_| "non-UTF8 DER time".to_string())?;
    let unix = parse_x509_time_unix(tag, s)?;
    Ok((rest, unix))
}

fn parse_x509_time_unix(tag: u8, s: &str) -> Result<u64, String> {
    let bytes = s.as_bytes();
    let (year, month, day, hour, min, sec) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280: 00-49 => 2000-2049, 50-99 => 1950-1999)
        0x17 => {
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return Err("unsupported UTCTime format".to_string());
            }
            let yy: i64 = s[0..2].parse().map_err(|_| "bad UTCTime year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (
                year,
                s[2..4].parse::<u32>().map_err(|_| "bad UTCTime month")?,
                s[4..6].parse::<u32>().map_err(|_| "bad UTCTime day")?,
                s[6..8].parse::<u64>().map_err(|_| "bad UTCTime hour")?,
                s[8..10].parse::<u64>().map_err(|_| "bad UTCTime min")?,
                s[10..12].parse::<u64>().map_err(|_| "bad UTCTime sec")?,
            )
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return Err("unsupported GeneralizedTime format".to_string());
            }
            (
                s[0..4].parse::<i64>().map_err(|_| "bad GeneralizedTime year")?,
                s[4..6].parse::<u32>().map_err(|_| "bad GeneralizedTime month")?,
                s[6..8].parse::<u32>().map_err(|_| "bad GeneralizedTime day")?,
                s[8..10].parse::<u64>().map_err(|_| "bad GeneralizedTime hour")?,
                s[10..12].parse::<u64>().map_err(|_| "bad GeneralizedTime min")?,
                s[12..14].parse::<u64>().map_err(|_| "bad GeneralizedTime sec")?,
            )
        }
        _ => return Err(format!("unexpected DER time tag 0x{tag:02x}")),
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return Err("out-of-range X.509 time component".to_string());
    }
    // Days from civil date (Howard Hinnant algorithm)
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return Err("X.509 time predates Unix epoch".to_string());
    }
    Ok((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

/// Extracts the exact DER-encoded `SubjectPublicKeyInfo` element (tag + length +
/// value) from an X.509 certificate's `TBSCertificate`.
pub fn extract_der_spki_slice(cert_der: &[u8]) -> Result<&[u8], String> {
    let (_, cert_body) = read_der_tlv(cert_der, 0x30)?;
    let (_, tbs_body) = read_der_tlv(cert_body, 0x30)?;

    let mut cur = tbs_body;
    // Optional explicit [0] version
    if cur.first() == Some(&0xA0) {
        let (next, _) = read_der_tlv(cur, 0xA0)?;
        cur = next;
    }
    // serialNumber (INTEGER)
    let (cur, _) = read_der_tlv(cur, 0x02)?;
    // signature (AlgorithmIdentifier SEQUENCE)
    let (cur, _) = read_der_tlv(cur, 0x30)?;
    // issuer (Name SEQUENCE)
    let (cur, _) = read_der_tlv(cur, 0x30)?;
    // validity (Validity SEQUENCE)
    let (cur, _) = read_der_tlv(cur, 0x30)?;
    // subject (Name SEQUENCE)
    let (cur, _) = read_der_tlv(cur, 0x30)?;
    // subjectPublicKeyInfo (SEQUENCE): return full TLV slice
    let (after_spki, _) = read_der_tlv(cur, 0x30)?;
    let spki_len = cur.len() - after_spki.len();
    Ok(&cur[..spki_len])
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".to_string());
    }
    if input[0] != expected_tag {
        return Err(format!(
            "unexpected DER tag 0x{:02x}, expected 0x{:02x}",
            input[0], expected_tag
        ));
    }
    let first_len = input[1];
    let (len, header_len) = if first_len < 0x80 {
        (first_len as usize, 2usize)
    } else {
        let num_bytes = (first_len & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err("invalid DER length encoding".to_string());
        }
        let mut val = 0usize;
        for &b in &input[2..2 + num_bytes] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + num_bytes)
    };
    if input.len() < header_len + len {
        return Err("DER value exceeds buffer".to_string());
    }
    Ok((
        &input[header_len + len..],
        &input[header_len..header_len + len],
    ))
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x30, &body)
}

fn der_oid(encoded_body: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded_body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn build_p384_spki_der(uncompressed_pub: &[u8]) -> Result<Vec<u8>, String> {
    if uncompressed_pub.len() != 97 || uncompressed_pub[0] != 0x04 {
        return Err("expected 97-byte uncompressed P-384 public key".to_string());
    }
    // id-ecPublicKey (1.2.840.10045.2.1) + secp384r1 (1.3.132.0.34)
    let alg = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        der_oid(&[0x2B, 0x81, 0x04, 0x00, 0x22]),
    ]);
    Ok(der_seq(&[alg, der_bit_string(uncompressed_pub)]))
}

pub fn build_p256_spki_der(uncompressed_pub: &[u8; 65]) -> Result<Vec<u8>, String> {
    if uncompressed_pub[0] != 0x04 {
        return Err("expected 65-byte uncompressed P-256 public key".to_string());
    }
    // id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    let alg = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    Ok(der_seq(&[alg, der_bit_string(uncompressed_pub)]))
}

pub fn build_ed25519_spki_der(pubkey: &[u8; 32]) -> Vec<u8> {
    // id-Ed25519 (1.3.101.112), no AlgorithmIdentifier parameters per RFC 8410
    let alg = der_seq(&[der_oid(&[0x2B, 0x65, 0x70])]);
    der_seq(&[alg, der_bit_string(pubkey)])
}

pub fn ecdsa_sha256_sig_alg_der() -> Vec<u8> {
    // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])])
}

pub fn ed25519_sig_alg_der() -> Vec<u8> {
    // id-Ed25519 (1.3.101.112)
    der_seq(&[der_oid(&[0x2B, 0x65, 0x70])])
}

/// Builds an unsigned X.509 v3 `TBSCertificate` so a 2-of-2 threshold key
/// (`mx-1` + `mx-2`) can jointly sign the cert without reconstructing the private key.
pub fn build_x509_v3_tbs_der(
    hostname: &str,
    spki_der: &[u8],
    sig_alg_der: &[u8],
) -> Result<Vec<u8>, String> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|_| "serial rng failed".to_string())?;
    serial[0] = (serial[0] & 0x7F) | 0x01;
    let serial_der = der_tlv(0x02, &serial);

    let cn_atv = der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0C, hostname.as_bytes()),
    ]);
    let name = der_seq(&[der_tlv(0x31, &cn_atv)]);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_760_000_000);
    let not_before = format_generalized_time(now.saturating_sub(3600));
    let not_after = format_generalized_time(now.saturating_add(CERT_VALIDITY_SECS));
    let validity = der_seq(&[
        der_tlv(0x18, not_before.as_bytes()),
        der_tlv(0x18, not_after.as_bytes()),
    ]);

    let ext_bc = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x13]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_seq(&[])),
    ]);
    let ext_ku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x0F]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_tlv(0x03, &[0x07, 0x80])),
    ]);
    let ext_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]),
        ),
    ]);
    let ext_san = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x11]),
        der_tlv(0x04, &der_seq(&[der_tlv(0x82, hostname.as_bytes())])),
    ]);
    let extensions = der_tlv(0xA3, &der_seq(&[ext_bc, ext_ku, ext_eku, ext_san]));

    Ok(der_seq(&[
        version,
        serial_der,
        sig_alg_der.to_vec(),
        name.clone(),
        validity,
        name,
        spki_der.to_vec(),
        extensions,
    ]))
}

pub fn assemble_x509_v3_der(tbs_der: &[u8], sig_alg_der: &[u8], sig_bytes: &[u8]) -> Vec<u8> {
    der_seq(&[
        tbs_der.to_vec(),
        sig_alg_der.to_vec(),
        der_bit_string(sig_bytes),
    ])
}

/// Builds an unsigned RFC 2986 `CertificationRequestInfo` for threshold ACME CSR signing.
pub fn build_pkcs10_csr_cri_der(hostname: &str, spki_der: &[u8]) -> Vec<u8> {
    let version = der_tlv(0x02, &[0x00]);
    let cn_atv = der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0C, hostname.as_bytes()),
    ]);
    let subject = der_seq(&[der_tlv(0x31, &cn_atv)]);
    let ext_san = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x11]),
        der_tlv(0x04, &der_seq(&[der_tlv(0x82, hostname.as_bytes())])),
    ]);
    let ext_req_attr = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E]),
        der_tlv(0x31, &der_seq(&[ext_san])),
    ]);
    let attributes = der_tlv(0xA0, &ext_req_attr);
    der_seq(&[version, subject, spki_der.to_vec(), attributes])
}

pub fn assemble_pkcs10_csr_pem(cri_der: &[u8], sig_alg_der: &[u8], sig_bytes: &[u8]) -> String {
    let csr_der = der_seq(&[
        cri_der.to_vec(),
        sig_alg_der.to_vec(),
        der_bit_string(sig_bytes),
    ]);
    encode_csr_pem(&csr_der)
}

fn build_self_signed_x509_v3(
    hostname: &str,
    keypair: &EcdsaKeyPair,
    spki_der: &[u8],
    rng: &SystemRandom,
) -> Result<Vec<u8>, String> {
    // Version [0] EXPLICIT INTEGER v3 (2)
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));

    // Positive 16-byte random serial number
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|_| "serial rng failed".to_string())?;
    serial[0] = (serial[0] & 0x7F) | 0x01;
    let serial_der = der_tlv(0x02, &serial);

    // ecdsa-with-SHA384 (1.2.840.10045.4.3.3)
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03])]);

    // Subject / Issuer: CN=<hostname>
    let cn_atv = der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),       // commonName 2.5.4.3
        der_tlv(0x0C, hostname.as_bytes()), // UTF8String
    ]);
    let name = der_seq(&[der_tlv(0x31, &cn_atv)]);

    // Validity (GeneralizedTime YYYYMMDDHHMMSSZ, backdated 1 hour for skew)
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_760_000_000);
    let not_before = format_generalized_time(now.saturating_sub(3600));
    let not_after = format_generalized_time(now.saturating_add(CERT_VALIDITY_SECS));
    let validity = der_seq(&[
        der_tlv(0x18, not_before.as_bytes()),
        der_tlv(0x18, not_after.as_bytes()),
    ]);

    // Extensions:
    // - BasicConstraints (2.5.29.19): cA=false (critical)
    let ext_bc = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x13]),
        der_tlv(0x01, &[0xFF]), // critical = true
        der_tlv(0x04, &der_seq(&[])),
    ]);
    // - KeyUsage (2.5.29.15): digitalSignature (bit 0 = 0x80) (critical)
    let ext_ku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x0F]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_tlv(0x03, &[0x07, 0x80])),
    ]);
    // - ExtendedKeyUsage (2.5.29.37): id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
    let ext_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]),
        ),
    ]);
    // - SubjectAltName (2.5.29.17): dNSName [2] IMPLICIT IA5String
    let ext_san = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x11]),
        der_tlv(0x04, &der_seq(&[der_tlv(0x82, hostname.as_bytes())])),
    ]);
    let extensions = der_tlv(0xA3, &der_seq(&[ext_bc, ext_ku, ext_eku, ext_san]));

    let tbs = der_seq(&[
        version,
        serial_der,
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki_der.to_vec(),
        extensions,
    ]);

    let sig = keypair
        .sign(rng, &tbs)
        .map_err(|_| "failed to sign enclave X.509 certificate".to_string())?;

    Ok(der_seq(&[tbs, sig_alg, der_bit_string(sig.as_ref())]))
}

/// Builds a standards-compliant RFC 2986 PKCS#10 Certificate Signing Request
/// (`CN=<hostname>`, `subjectAltName=DNS:<hostname>`) signed by the enclave's
/// ECDSA P-384 private key. Only this public CSR ever leaves TEE RAM for ACME
/// DNS-01 certificate issuance (`acme.sh --signcsr`).
fn build_pkcs10_csr_der(
    hostname: &str,
    keypair: &EcdsaKeyPair,
    spki_der: &[u8],
    rng: &SystemRandom,
) -> Result<Vec<u8>, String> {
    // Version: INTEGER 0
    let version = der_tlv(0x02, &[0x00]);
    // Subject: CN=<hostname>
    let cn_atv = der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0C, hostname.as_bytes()),
    ]);
    let subject = der_seq(&[der_tlv(0x31, &cn_atv)]);
    // Attribute [0] IMPLICIT: extensionRequest (1.2.840.113549.1.9.14) -> SAN dNSName
    let ext_san = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x11]),
        der_tlv(0x04, &der_seq(&[der_tlv(0x82, hostname.as_bytes())])),
    ]);
    let ext_req_attr = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E]),
        der_tlv(0x31, &der_seq(&[ext_san])),
    ]);
    let attributes = der_tlv(0xA0, &ext_req_attr);

    let cri = der_seq(&[version, subject, spki_der.to_vec(), attributes]);
    // ecdsa-with-SHA384 (1.2.840.10045.4.3.3)
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03])]);
    let sig = keypair
        .sign(rng, &cri)
        .map_err(|_| "failed to sign enclave PKCS#10 CSR".to_string())?;

    Ok(der_seq(&[cri, sig_alg, der_bit_string(sig.as_ref())]))
}

fn encode_csr_pem(csr_der: &[u8]) -> String {
    let b64 = BASE64.encode(csr_der);
    let mut out = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE REQUEST-----\n");
    out
}

pub fn encode_cert_pem(cert_der: &[u8]) -> String {
    let b64 = BASE64.encode(cert_der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn format_generalized_time(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Civil from days (Howard Hinnant algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z")
}

fn seal_pkcs8(pkcs8: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    seal_pkcs8_with_magic(pkcs8, key, SEAL_MAGIC)
}

fn seal_pkcs8_with_magic(pkcs8: &[u8], key: &[u8; 32], magic: &[u8; 8]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(&mut nonce_bytes).map_err(|_| "nonce rng failed".to_string())?;
    let nonce = XNonce::from(nonce_bytes);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: pkcs8,
                aad: magic,
            },
        )
        .map_err(|_| "enclave MX TLS seal encrypt failed".to_string())?;

    let mut out = Vec::with_capacity(magic.len() + 24 + ct.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unseal_pkcs8(blob: &[u8], key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String> {
    unseal_pkcs8_with_magic(blob, key, SEAL_MAGIC)
}

fn unseal_pkcs8_with_magic(
    blob: &[u8],
    key: &[u8; 32],
    magic: &[u8; 8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if blob.len() < magic.len() + 24 + 16 || &blob[..magic.len()] != magic {
        return Err("invalid sealed enclave MX TLS key header".to_string());
    }
    let nonce_arr: [u8; 24] = blob[magic.len()..magic.len() + 24]
        .try_into()
        .map_err(|_| "invalid nonce length".to_string())?;
    let nonce = XNonce::from(nonce_arr);
    let ct = &blob[magic.len() + 24..];
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct,
                aad: magic,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "sealed enclave MX TLS key decryption failed".to_string())
}

fn unique_enclave_tmp_path(path: &Path, suffix: &str) -> PathBuf {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("enclave");
    let tmp_name = format!(".{file_name}.{suffix}.{pid}.{seq}");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn write_atomic_with_mode(path: &Path, bytes: &[u8], mode: u32, label: &str) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create {label} dir failed: {e}"))?;
    }
    let tmp = unique_enclave_tmp_path(path, "tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let write_res = (|| -> Result<(), String> {
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("create {label} tmp failed: {e}"))?;
        file.write_all(bytes)
            .map_err(|e| format!("write {label} tmp failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync {label} tmp failed: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {label} tmp failed: {err}"));
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic_with_mode(path, bytes, 0o600, "seal")
}

pub(crate) fn write_public_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic_with_mode(path, bytes, 0o644, "cert")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phoenix_bridge::{build_mx_tls_acceptor, build_mx_tls_acceptor_with_resolver};

    #[test]
    fn generates_valid_rustls_enclave_cert_and_preserves_spki_across_sealed_restart() {
        let tmp = std::env::temp_dir().join(format!(
            "elektrine-mx-enclave-tls-{}.enc",
            std::process::id()
        ));
        let cert_out = std::env::temp_dir().join(format!(
            "elektrine-mx-enclave-chain-{}.pem",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&cert_out);
        let key = [0x77u8; 32];

        let first =
            load_or_generate_enclave_tls("mx.elektrine.com", Some(&tmp), Some(&key), None).unwrap();
        assert!(first.enclave_generated);
        assert_eq!(first.spki_sha256_hex.len(), 64);
        assert!(
            first
                .csr_pem
                .starts_with("-----BEGIN CERTIFICATE REQUEST-----\n")
        );
        assert!(
            first
                .csr_pem
                .ends_with("-----END CERTIFICATE REQUEST-----\n")
        );

        // Must be accepted directly by rustls ServerConfig
        let first_cert_pem = encode_cert_pem(first.certs[0].as_ref());
        let resolver = Arc::new(
            DynamicEnclaveCertResolver::new(
                first.certs,
                first.priv_key,
                first.spki_sha256_hex.clone(),
                Some(cert_out.clone()),
            )
            .unwrap(),
        );
        assert!(build_mx_tls_acceptor_with_resolver(resolver.clone()).is_ok());

        // Verify generated PKCS#10 CSR with OpenSSL when available on host.
        if let Ok(mut child) = std::process::Command::new("openssl")
            .args(["req", "-noout", "-verify", "-text"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            use std::io::Write;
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
            assert!(txt.contains("CN=mx.elektrine.com") || txt.contains("CN = mx.elektrine.com"));
            assert!(txt.contains("DNS:mx.elektrine.com"));
            assert!(txt.contains("secp384r1"), "expected P-384 CSR, got:\n{txt}");
            assert!(
                txt.contains("ecdsa-with-SHA384"),
                "expected SHA-384 CSR signature, got:\n{txt}"
            );
        }

        // Installing a matching chain (2 certs) hot-swaps active cert count and writes PEM to disk.
        let chain_pem = format!("{first_cert_pem}{first_cert_pem}");
        assert_eq!(resolver.install_ca_chain_pem(&chain_pem).unwrap(), 2);
        assert_eq!(resolver.active_cert_count(), 2);
        assert!(cert_out.is_file());

        // Installing a cert belonging to a different keypair fails closed on SPKI mismatch.
        let other = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let other_pem = encode_cert_pem(other.certs[0].as_ref());
        assert!(resolver.install_ca_chain_pem(&other_pem).is_err());

        // Reloading from sealed blob produces the exact same DANE TLSA 3 1 1 SPKI digest
        let second =
            load_or_generate_enclave_tls("mx.elektrine.com", Some(&tmp), Some(&key), None).unwrap();
        assert_eq!(second.spki_sha256_hex, first.spki_sha256_hex);
        assert!(build_mx_tls_acceptor(second.certs, second.priv_key).is_ok());

        // Wrong key fails closed
        let wrong =
            load_or_generate_enclave_tls("mx.elektrine.com", Some(&tmp), Some(&[0x11u8; 32]), None);
        assert!(wrong.is_err());

        // Legacy ELKMTX01 (P-256) blob fails closed on wrong key, and rotates in place to ELKMTX02 (P-384) on valid key
        let legacy_blob =
            seal_pkcs8_with_magic(b"legacy-p256-pkcs8", &key, LEGACY_SEAL_MAGIC_P256).unwrap();
        write_atomic(&tmp, &legacy_blob).unwrap();
        assert!(
            load_or_generate_enclave_tls("mx.elektrine.com", Some(&tmp), Some(&[0x22u8; 32]), None)
                .is_err()
        );
        let migrated =
            load_or_generate_enclave_tls("mx.elektrine.com", Some(&tmp), Some(&key), None).unwrap();
        assert_eq!(migrated.spki_sha256_hex.len(), 64);
        assert_eq!(&fs::read(&tmp).unwrap()[..8], SEAL_MAGIC);
        let persisted =
            load_or_generate_enclave_tls("mx.elektrine.com", Some(&tmp), Some(&key), None).unwrap();
        assert_eq!(persisted.spki_sha256_hex, migrated.spki_sha256_hex);

        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&cert_out);
    }

    #[test]
    fn cert_renewal_info_detects_self_signed_and_parses_x509_times() {
        let mat = load_or_generate_enclave_tls("node1.nodes.elektrine.net", None, None, None)
            .expect("enclave tls");
        let (is_ca_signed, not_after) =
            extract_der_cert_renewal_info(mat.certs[0].as_ref()).expect("parse cert info");
        assert!(!is_ca_signed, "self-signed enclave cert must report is_ca_signed=false");
        assert!(not_after > 1_700_000_000);

        let resolver = DynamicEnclaveCertResolver::new(
            mat.certs,
            mat.priv_key,
            mat.spki_sha256_hex,
            None,
        )
        .expect("resolver");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(resolver.needs_ca_cert_renewal(now));

        // Round-trip GeneralizedTime and UTCTime parsing
        let ts: u64 = 1_798_243_200; // 2026-12-26T00:00:00Z
        assert_eq!(format_generalized_time(ts), "20261226000000Z");
        assert_eq!(parse_x509_time_unix(0x18, "20261226000000Z").unwrap(), ts);
        assert_eq!(parse_x509_time_unix(0x17, "261226000000Z").unwrap(), ts);
    }
}
