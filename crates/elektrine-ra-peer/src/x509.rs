//! Minimal, zero-unsafe ASN.1 DER X.509 parser and signature verifier for AMD SEV-SNP
//! `ARK -> ASK -> VCEK` certificate chains.

use data_encoding::BASE64;
use ring::signature::{self, UnparsedPublicKey};

/// DER-encoded OID bytes (value portion only, without tag 0x06 and length).
const OID_RSA_PKCS1_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// AMD VCEK custom X.509 v3 extension OIDs (`1.3.6.1.4.1.3704.1.*`).
/// Prefix `1.3.6.1.4.1.3704.1` = `2b 06 01 04 01 9c 78 01`.
const OID_AMD_PRODUCT_NAME: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x02];
const OID_AMD_BL_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x01];
const OID_AMD_TEE_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x02];
const OID_AMD_SNP_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x03];
const OID_AMD_UCODE_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x08];
const OID_AMD_FMC_SPL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x09];
const OID_AMD_HW_ID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x04];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertSigAlg {
    RsaPssSha384,
    RsaPkcs1Sha384,
}

#[derive(Debug, Clone)]
pub enum CertPubKey<'a> {
    /// Raw DER-encoded `RSAPublicKey` (`SEQUENCE { n INTEGER, e INTEGER }`) as accepted by `ring`.
    RsaPkcs1(&'a [u8]),
    /// Uncompressed 97-byte SEC1 P-384 public key (`0x04 || X(48) || Y(48)`).
    EcP384Uncompressed(&'a [u8]),
}

#[derive(Debug, Clone, Default)]
pub struct AmdVcekExtensions {
    pub product_name: Option<String>,
    pub bl_spl: Option<u8>,
    pub tee_spl: Option<u8>,
    pub snp_spl: Option<u8>,
    pub ucode_spl: Option<u8>,
    pub fmc_spl: Option<u8>,
    pub hw_id: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ParsedX509<'a> {
    pub tbs_der: &'a [u8],
    pub sig_alg: CertSigAlg,
    pub sig_bytes: &'a [u8],
    pub pub_key: CertPubKey<'a>,
    pub amd_ext: AmdVcekExtensions,
}

/// Low-level ASN.1 DER TLV slice reader.
struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    /// Reads one TLV element, returning `(tag, full_tlv_bytes, value_bytes)`.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), String> {
        let start = self.pos;
        let tag = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| "unexpected EOF reading DER tag".to_string())?;
        self.pos += 1;

        let len_first = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| "unexpected EOF reading DER length".to_string())?;
        self.pos += 1;

        let len = if (len_first & 0x80) == 0 {
            len_first as usize
        } else {
            let num_bytes = (len_first & 0x7f) as usize;
            if num_bytes == 0 || num_bytes > 4 {
                return Err("unsupported DER indefinite or >4-byte length".to_string());
            }
            let mut acc: usize = 0;
            for _ in 0..num_bytes {
                let b = *self
                    .buf
                    .get(self.pos)
                    .ok_or_else(|| "unexpected EOF reading DER length bytes".to_string())?;
                self.pos += 1;
                acc = (acc << 8) | (b as usize);
            }
            acc
        };

        let val_start = self.pos;
        let val_end = val_start
            .checked_add(len)
            .ok_or_else(|| "DER length overflow".to_string())?;
        if val_end > self.buf.len() {
            return Err("DER element truncated past buffer end".to_string());
        }
        self.pos = val_end;
        Ok((tag, &self.buf[start..val_end], &self.buf[val_start..val_end]))
    }

    fn read_expected(&mut self, expected_tag: u8) -> Result<(&'a [u8], &'a [u8]), String> {
        let (tag, full, val) = self.read_tlv()?;
        if tag != expected_tag {
            return Err(format!(
                "DER tag mismatch: expected 0x{expected_tag:02x}, got 0x{tag:02x}"
            ));
        }
        Ok((full, val))
    }
}

fn read_bit_string_payload(val: &[u8]) -> Result<&[u8], String> {
    if val.is_empty() {
        return Err("empty DER BIT STRING".to_string());
    }
    if val[0] != 0 {
        return Err(format!("non-zero BIT STRING unused bits: {}", val[0]));
    }
    Ok(&val[1..])
}

fn parse_sig_alg(seq_val: &[u8]) -> Result<CertSigAlg, String> {
    let mut r = DerReader::new(seq_val);
    let (_, oid) = r.read_expected(0x06)?;
    if oid == OID_RSA_PSS {
        Ok(CertSigAlg::RsaPssSha384)
    } else if oid == OID_RSA_PKCS1_SHA384 {
        Ok(CertSigAlg::RsaPkcs1Sha384)
    } else {
        Err("unsupported X.509 signature algorithm OID (expected RSA-PSS or RSA-PKCS1 SHA-384)".to_string())
    }
}

fn parse_spki<'a>(spki_val: &'a [u8]) -> Result<CertPubKey<'a>, String> {
    let mut r = DerReader::new(spki_val);
    let (_, alg_val) = r.read_expected(0x30)?;
    let (_, spk_bits) = r.read_expected(0x03)?;
    let key_bytes = read_bit_string_payload(spk_bits)?;

    let mut alg_r = DerReader::new(alg_val);
    let (_, alg_oid) = alg_r.read_expected(0x06)?;
    if alg_oid == OID_RSA_ENCRYPTION {
        // Verify key_bytes is a valid DER SEQUENCE (RSAPublicKey).
        let mut kr = DerReader::new(key_bytes);
        let (_, _) = kr.read_expected(0x30)?;
        Ok(CertPubKey::RsaPkcs1(key_bytes))
    } else if alg_oid == OID_EC_PUBLIC_KEY {
        let (_, curve_oid) = alg_r.read_expected(0x06)?;
        if curve_oid != OID_SECP384R1 {
            return Err("unsupported EC curve in VCEK SPKI (expected secp384r1)".to_string());
        }
        if key_bytes.len() != 97 || key_bytes[0] != 0x04 {
            return Err(format!(
                "invalid uncompressed P-384 public key length {}",
                key_bytes.len()
            ));
        }
        Ok(CertPubKey::EcP384Uncompressed(key_bytes))
    } else {
        Err("unsupported X.509 SubjectPublicKeyInfo algorithm".to_string())
    }
}

fn parse_amd_spl_value(extn_value: &[u8]) -> Result<u8, String> {
    // AMD encodes SPL extensions as DER INTEGER (tag 0x02) inside the OCTET STRING.
    let mut r = DerReader::new(extn_value);
    let (_, int_bytes) = r.read_expected(0x02)?;
    match int_bytes {
        [b] => Ok(*b),
        [0x00, b] => Ok(*b),
        _ => Err(format!(
            "unexpected AMD SPL DER integer length {}",
            int_bytes.len()
        )),
    }
}

fn parse_extensions(exts_seq_val: &[u8]) -> Result<AmdVcekExtensions, String> {
    let mut out = AmdVcekExtensions::default();
    let mut r = DerReader::new(exts_seq_val);
    while !r.is_empty() {
        let (_, ext_val) = r.read_expected(0x30)?;
        let mut er = DerReader::new(ext_val);
        let (_, oid) = er.read_expected(0x06)?;
        // Optional critical BOOLEAN (tag 0x01)
        if er.peek_tag() == Some(0x01) {
            let _ = er.read_tlv()?;
        }
        let (_, val_octets) = er.read_expected(0x04)?;

        if oid == OID_AMD_PRODUCT_NAME {
            let mut pr = DerReader::new(val_octets);
            if let Ok((tag, _, inner)) = pr.read_tlv()
                && matches!(tag, 0x16 | 0x0c | 0x13)
            {
                out.product_name = Some(String::from_utf8_lossy(inner).trim().to_string());
            } else {
                out.product_name = Some(String::from_utf8_lossy(val_octets).trim().to_string());
            }
        } else if oid == OID_AMD_BL_SPL {
            out.bl_spl = Some(parse_amd_spl_value(val_octets)?);
        } else if oid == OID_AMD_TEE_SPL {
            out.tee_spl = Some(parse_amd_spl_value(val_octets)?);
        } else if oid == OID_AMD_SNP_SPL {
            out.snp_spl = Some(parse_amd_spl_value(val_octets)?);
        } else if oid == OID_AMD_UCODE_SPL {
            out.ucode_spl = Some(parse_amd_spl_value(val_octets)?);
        } else if oid == OID_AMD_FMC_SPL {
            out.fmc_spl = Some(parse_amd_spl_value(val_octets)?);
        } else if oid == OID_AMD_HW_ID {
            // AMD encodes hwID either directly as raw octets inside extnValue or wrapped in an OCTET STRING.
            let raw = if val_octets.len() == 64 || val_octets.len() == 8 {
                val_octets
            } else {
                let mut hr = DerReader::new(val_octets);
                match hr.read_expected(0x04) {
                    Ok((_, inner)) => inner,
                    Err(_) => val_octets,
                }
            };
            out.hw_id = Some(raw.to_vec());
        }
    }
    Ok(out)
}

/// Parses a DER-encoded X.509 certificate into its TBS slice, signature, SPKI, and AMD extensions.
pub fn parse_x509_der(der: &[u8]) -> Result<ParsedX509<'_>, String> {
    let mut top = DerReader::new(der);
    let (_, cert_val) = top.read_expected(0x30)?;
    if !top.is_empty() {
        return Err("trailing bytes after X.509 DER certificate".to_string());
    }

    let mut cr = DerReader::new(cert_val);
    let (tbs_der, tbs_val) = cr.read_expected(0x30)?;
    let (_, sig_alg_val) = cr.read_expected(0x30)?;
    let (_, sig_bits_val) = cr.read_expected(0x03)?;

    let sig_alg = parse_sig_alg(sig_alg_val)?;
    let sig_bytes = read_bit_string_payload(sig_bits_val)?;

    // Parse TBSCertificate:
    //   [0] version OPTIONAL
    //   serialNumber INTEGER
    //   signature AlgorithmIdentifier
    //   issuer Name
    //   validity Validity
    //   subject Name
    //   subjectPublicKeyInfo SubjectPublicKeyInfo
    //   [1] issuerUniqueID OPTIONAL
    //   [2] subjectUniqueID OPTIONAL
    //   [3] extensions OPTIONAL
    let mut tr = DerReader::new(tbs_val);
    if tr.peek_tag() == Some(0xa0) {
        let _ = tr.read_tlv()?;
    }
    let _ = tr.read_expected(0x02)?; // serialNumber
    let _ = tr.read_expected(0x30)?; // signature
    let _ = tr.read_expected(0x30)?; // issuer
    let _ = tr.read_expected(0x30)?; // validity
    let _ = tr.read_expected(0x30)?; // subject
    let (_, spki_val) = tr.read_expected(0x30)?; // subjectPublicKeyInfo
    let pub_key = parse_spki(spki_val)?;

    let mut amd_ext = AmdVcekExtensions::default();
    while !tr.is_empty() {
        let (tag, _, val) = tr.read_tlv()?;
        if tag == 0xa3 {
            let mut er = DerReader::new(val);
            let (_, exts_seq_val) = er.read_expected(0x30)?;
            amd_ext = parse_extensions(exts_seq_val)?;
        }
    }

    Ok(ParsedX509 {
        tbs_der,
        sig_alg,
        sig_bytes,
        pub_key,
        amd_ext,
    })
}

/// Verifies `child`'s X.509 signature using `issuer`'s RSA public key.
pub fn verify_cert_signed_by(child: &ParsedX509<'_>, issuer: &ParsedX509<'_>) -> Result<(), String> {
    let CertPubKey::RsaPkcs1(rsa_pub_der) = issuer.pub_key else {
        return Err("issuer certificate does not contain an RSA public key".to_string());
    };
    let alg: &'static dyn signature::VerificationAlgorithm = match child.sig_alg {
        CertSigAlg::RsaPssSha384 => &signature::RSA_PSS_2048_8192_SHA384,
        CertSigAlg::RsaPkcs1Sha384 => &signature::RSA_PKCS1_2048_8192_SHA384,
    };
    UnparsedPublicKey::new(alg, rsa_pub_der)
        .verify(child.tbs_der, child.sig_bytes)
        .map_err(|_| "X.509 RSA signature verification failed".to_string())
}

/// Decodes all `-----BEGIN CERTIFICATE-----` blocks from a PEM byte slice into DER vectors.
pub fn decode_pem_certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "PEM chain is not valid UTF-8".to_string())?;
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if line == "-----END CERTIFICATE-----" {
            if !in_cert {
                return Err("unexpected END CERTIFICATE in PEM".to_string());
            }
            in_cert = false;
            let der = BASE64
                .decode(b64.as_bytes())
                .map_err(|e| format!("invalid base64 in PEM certificate: {e}"))?;
            certs.push(der);
        } else if in_cert {
            b64.push_str(line);
        }
    }
    if certs.is_empty() {
        return Err("no PEM certificates found".to_string());
    }
    Ok(certs)
}
