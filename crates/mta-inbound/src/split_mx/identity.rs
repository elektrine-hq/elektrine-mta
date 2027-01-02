use std::env;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use data_encoding::HEXLOWER_PERMISSIVE;
use elektrine_core::{FrostKeyShare, P256ThresholdKeyShare, PartyId};
use rustls::SignatureScheme;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use sha2::{Digest, Sha256};

use super::SplitMxRole;

#[derive(Clone)]
pub enum SplitMxThresholdTlsIdentity {
    /// 2-of-2 Threshold ECDSA P-256 (`SignatureScheme::ECDSA_NISTP256_SHA256`).
    /// Compatible with WebPKI ACME CAs (Let's Encrypt, Google Trust Services, ZeroSSL) and DANE.
    P256(Arc<P256ThresholdKeyShare>),
    /// 2-of-2 RFC 9591 FROST(Ed25519, SHA-512) (`SignatureScheme::ED25519`).
    FrostEd25519 {
        share: Arc<FrostKeyShare>,
        peer_verifying_share: [u8; 32],
    },
}

impl SplitMxThresholdTlsIdentity {
    pub fn scheme(&self) -> SignatureScheme {
        match self {
            Self::P256(_) => SignatureScheme::ECDSA_NISTP256_SHA256,
            Self::FrostEd25519 { .. } => SignatureScheme::ED25519,
        }
    }

    pub fn spki_der(&self) -> Result<Vec<u8>, String> {
        match self {
            Self::P256(key) => crate::enclave_tls::build_p256_spki_der(key.group_pubkey()),
            Self::FrostEd25519 { share, .. } => Ok(crate::enclave_tls::build_ed25519_spki_der(
                &share.group_public_key_bytes(),
            )),
        }
    }

    pub fn sig_alg_der(&self) -> Vec<u8> {
        match self {
            Self::P256(_) => crate::enclave_tls::ecdsa_sha256_sig_alg_der(),
            Self::FrostEd25519 { .. } => crate::enclave_tls::ed25519_sig_alg_der(),
        }
    }

    pub fn spki_sha256_hex(&self) -> Result<String, String> {
        let spki = self.spki_der()?;
        Ok(data_encoding::HEXLOWER.encode(&Sha256::digest(&spki)))
    }

    pub fn from_env(role: SplitMxRole) -> Result<Option<Self>, String> {
        let party = match role {
            SplitMxRole::Primary => PartyId::A,
            SplitMxRole::Secondary => PartyId::B,
        };
        if let (Ok(share_hex), Ok(peer_hex)) = (
            env::var("SPLIT_MX_TLS_P256_SHARE_HEX"),
            env::var("SPLIT_MX_TLS_P256_PEER_PUB_HEX"),
        ) {
            let share_hex = share_hex.trim();
            let peer_hex = peer_hex.trim();
            if !share_hex.is_empty() && !peer_hex.is_empty() {
                let share_bytes: [u8; 32] = decode_fixed_hex(share_hex)?;
                let peer_bytes: [u8; 65] = decode_fixed_hex(peer_hex)?;
                let key = P256ThresholdKeyShare::from_share_and_peer_pubkey(
                    party,
                    &share_bytes,
                    &peer_bytes,
                )
                .map_err(|e| format!("invalid SPLIT_MX_TLS_P256 share: {e}"))?;
                return Ok(Some(Self::P256(Arc::new(key))));
            }
        }
        if let (Ok(share_hex), Ok(group_hex), Ok(peer_vk_hex)) = (
            env::var("SPLIT_MX_TLS_FROST_SHARE_HEX"),
            env::var("SPLIT_MX_TLS_FROST_GROUP_PK_HEX"),
            env::var("SPLIT_MX_TLS_FROST_PEER_VK_HEX"),
        ) {
            let share_hex = share_hex.trim();
            let group_hex = group_hex.trim();
            let peer_vk_hex = peer_vk_hex.trim();
            if !share_hex.is_empty() && !group_hex.is_empty() && !peer_vk_hex.is_empty() {
                let share_bytes: [u8; 32] = decode_fixed_hex(share_hex)?;
                let group_pk: [u8; 32] = decode_fixed_hex(group_hex)?;
                let peer_vk: [u8; 32] = decode_fixed_hex(peer_vk_hex)?;
                let node_id = match role {
                    SplitMxRole::Primary => 1,
                    SplitMxRole::Secondary => 2,
                };
                let key = FrostKeyShare::from_bytes(node_id, 2, 2, &share_bytes, &group_pk)
                    .map_err(|e| format!("invalid SPLIT_MX_TLS_FROST share: {e}"))?;
                return Ok(Some(Self::FrostEd25519 {
                    share: Arc::new(key),
                    peer_verifying_share: peer_vk,
                }));
            }
        }
        Ok(None)
    }
}

pub(super) fn decode_fixed_hex<const N: usize>(hex_str: &str) -> Result<[u8; N], String> {
    let raw = HEXLOWER_PERMISSIVE
        .decode(hex_str.as_bytes())
        .map_err(|_| "invalid hex encoding".to_string())?;
    raw.try_into()
        .map_err(|_| format!("expected {N} bytes after hex decode"))
}

/// Public certificate chain paired with a 2-of-2 threshold TLS signing identity.
/// Contains ZERO full private key material.
#[derive(Clone)]
pub struct SplitMxThresholdCertBundle {
    pub certs: Vec<CertificateDer<'static>>,
    pub identity: SplitMxThresholdTlsIdentity,
}

impl SplitMxThresholdCertBundle {
    pub fn new(
        certs: Vec<CertificateDer<'static>>,
        identity: SplitMxThresholdTlsIdentity,
    ) -> Result<Self, String> {
        let leaf = certs
            .first()
            .ok_or_else(|| "threshold TLS cert chain is empty".to_string())?;
        let leaf_spki = crate::enclave_tls::extract_der_spki_sha256_hex(leaf.as_ref())?;
        let expected_spki = identity.spki_sha256_hex()?;
        if leaf_spki != expected_spki {
            return Err(
                "threshold TLS cert leaf SPKI does not match 2-of-2 group public key".to_string(),
            );
        }
        Ok(Self { certs, identity })
    }
}

/// Live hot-swappable holder for the Split-MX 2-of-2 threshold certificate chain.
/// Contains ZERO full private key material; verifies every installed chain's leaf
/// SPKI against the 2-of-2 group public key before activating and persisting it.
pub struct SplitMxThresholdCertStore {
    identity: SplitMxThresholdTlsIdentity,
    spki_sha256_hex: String,
    active: RwLock<Option<Arc<SplitMxThresholdCertBundle>>>,
    persist_lock: Mutex<()>,
    cert_out_path: Option<PathBuf>,
}

impl SplitMxThresholdCertStore {
    pub fn new(
        identity: SplitMxThresholdTlsIdentity,
        initial_certs: Option<Vec<CertificateDer<'static>>>,
        cert_out_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let spki_sha256_hex = identity.spki_sha256_hex()?;
        let initial_bundle = match initial_certs {
            Some(certs) if !certs.is_empty() => Some(Arc::new(SplitMxThresholdCertBundle::new(
                certs,
                identity.clone(),
            )?)),
            _ => None,
        };
        Ok(Self {
            identity,
            spki_sha256_hex,
            active: RwLock::new(initial_bundle),
            persist_lock: Mutex::new(()),
            cert_out_path,
        })
    }

    pub fn identity(&self) -> &SplitMxThresholdTlsIdentity {
        &self.identity
    }

    pub fn spki_sha256_hex(&self) -> &str {
        &self.spki_sha256_hex
    }

    pub fn active_bundle(&self) -> Option<Arc<SplitMxThresholdCertBundle>> {
        self.active
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(Arc::clone))
    }

    pub fn install_ca_chain_pem(&self, fullchain_pem: &str) -> Result<usize, String> {
        let trimmed = fullchain_pem.trim();
        if trimmed.is_empty() {
            return Err("empty certificate chain PEM".to_string());
        }
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_reader_iter(&mut BufReader::new(trimmed.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("invalid certificate PEM: {e}"))?;
        let count = certs.len();
        let bundle = Arc::new(SplitMxThresholdCertBundle::new(
            certs,
            self.identity.clone(),
        )?);
        let _persist_guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut guard = self
                .active
                .write()
                .map_err(|_| "split-MX cert store lock poisoned".to_string())?;
            *guard = Some(bundle);
        }
        if let Some(ref path) = self.cert_out_path
            && let Err(err) = crate::enclave_tls::write_public_atomic(path, trimmed.as_bytes())
        {
            eprintln!(
                "WARN: installed Split-MX threshold CA chain in RAM, but failed to persist to {}: {err}",
                path.display()
            );
        }
        Ok(count)
    }
}

/// Offset-aware mask stream matching `elektrine_core::derive_recipient_mask_stream`.
pub(super) fn validate_csr_hostname(raw: &str) -> Result<String, String> {
    let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 || !clean.contains('.') {
        return Err("invalid CSR hostname".to_string());
    }
    for label in clean.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("invalid CSR hostname label".to_string());
        }
    }
    Ok(clean)
}

pub(super) fn validate_csr_hostname_with_allowlist(raw: &str, allowed: &[String]) -> Result<String, String> {
    let clean = validate_csr_hostname(raw)?;
    if allowed.is_empty() {
        return Err(
            "SignCsr rejected: SPLIT_MX_ALLOWED_CSR_HOSTS allowlist must be non-empty".to_string(),
        );
    }
    if !allowed.iter().any(|h| h == &clean) {
        return Err("CSR hostname not in SPLIT_MX_ALLOWED_CSR_HOSTS allowlist".to_string());
    }
    Ok(clean)
}

