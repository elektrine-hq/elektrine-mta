//! Real interactive two-party 2PC-TLS Split-MX WireGuard peer protocol.
//!
//! `mx-1` (`SplitMxPeerClient`, facing port 25) and `mx-2` (`SplitMxPeerServer`,
//! on a separate provider over WireGuard) jointly execute:
//! 1. Dealerless Chou-Orlandi base OT + bi-directional IKNP OT extension.
//! 2. 2PC RFC 7748 X25519 + 2PC A2B mod (2^255 - 19) + 2PC SHA-256 TLS 1.3 HKDF.
//! 3. 1-RTT Half-Gates Yao GC AES-128-CTR + O(log m) interactive GF(2^128) GHASH.
//! 4. One-way `Envelope -> SealedRecordMode` ratchet on `mx-2` so once SMTP `DATA`
//!    begins, `mx-2` cryptographically refuses to open any plaintext bytes and
//!    seals its `client_app_key` share directly to the recipient's PQ key while
//!    passing raw AES-128-GCM TLS 1.3 records straight through untouched.
//!
//! Neither `mx-1` nor `mx-2` ever transmits its key share or holds `K_tls` or
//! email plaintext in RAM.

mod client;
mod identity;
mod protocol;
mod server;
#[cfg(test)]
mod tests;
mod transport;

use std::env;
use std::fs;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use elektrine_core::MAX_SEALED_TLS13_RECORDS;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use zeroize::Zeroizing;

pub use client::SplitMxPeerClient;
pub use identity::{
    SplitMxThresholdCertBundle, SplitMxThresholdCertStore, SplitMxThresholdTlsIdentity,
};
pub use server::SplitMxPeerServer;
pub use transport::SplitMxRaConfig;

pub(super) const MAX_RPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
pub(super) const SPLIT_MX_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_500);
pub(super) const SPLIT_MX_PEER_COOLDOWN: Duration = Duration::from_secs(30);
pub(super) const SPLIT_MX_IO_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const GC_CHUNK_AES_BLOCKS: usize = 64;
pub(super) const MAX_ENVELOPE_RECORD_BYTES: usize = 2048;
pub(super) const MAX_ENVELOPE_TOTAL_BYTES: usize = 4096;
pub(super) const MAX_ENVELOPE_RECORDS: usize = 16;
/// Default maximum SMTP `DATA` size accepted on Sealed-Record Split-MX (25 MiB)
/// without per-block Yao Garbled Circuits.
pub const DEFAULT_SPLIT_MX_SEALED_RECORD_MAX_BYTES: usize = 26_214_400;
pub(super) const MAX_SEALED_RECORD_EOD_CHECKS: usize = MAX_SEALED_TLS13_RECORDS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitMxRole {
    Primary,
    Secondary,
}

#[derive(Clone)]
pub struct SplitMxConfig {
    pub enabled: bool,
    pub role: SplitMxRole,
    pub peer_addr: String,
    pub listen_addr: Option<String>,
    pub hmac_key: Zeroizing<Vec<u8>>,
    pub threshold_tls: Option<SplitMxThresholdTlsIdentity>,
    pub threshold_cert_bundle: Option<Arc<SplitMxThresholdCertBundle>>,
    pub threshold_cert_store: Option<Arc<SplitMxThresholdCertStore>>,
    /// Whether to fall back to single-box SEV-SNP enclave TLS on ClientHellos
    /// that do not match TLS 1.3 + `TLS_AES_128_GCM_SHA256` + X25519 (e.g.
    /// TLS 1.2, AES-256-GCM-only, or P-256-only senders). Defaults to `true` so
    /// external MTAs are never dropped; set `SPLIT_MX_ALLOW_SINGLE_BOX_FALLBACK=false`
    /// to enforce strict Split-MX-only mode.
    pub allow_single_box_fallback: bool,
    /// Maximum aggregate TLS 1.3 ciphertext bytes accepted on Sealed-Record Split-MX.
    pub sealed_record_max_bytes: usize,
}

impl SplitMxConfig {
    pub fn active_threshold_cert_bundle(&self) -> Option<Arc<SplitMxThresholdCertBundle>> {
        self.threshold_cert_store
            .as_ref()
            .and_then(|store| store.active_bundle())
            .or_else(|| self.threshold_cert_bundle.as_ref().map(Arc::clone))
    }

    pub fn from_env() -> Option<Self> {
        let enabled = env::var("SPLIT_MX_ENABLED")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if !enabled {
            return None;
        }
        let role = match env::var("SPLIT_MX_ROLE")
            .unwrap_or_else(|_| "primary".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "secondary" => SplitMxRole::Secondary,
            _ => SplitMxRole::Primary,
        };
        let peer_addr = env::var("SPLIT_MX_PEER_ADDR")
            .unwrap_or_default()
            .trim()
            .to_string();
        let listen_addr = env::var("SPLIT_MX_LISTEN_ADDR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let hmac_key = Zeroizing::new(
            env::var("SPLIT_MX_HMAC_KEY")
                .ok()?
                .trim()
                .as_bytes()
                .to_vec(),
        );
        if hmac_key.len() < 16 {
            return None;
        }
        if role == SplitMxRole::Primary && peer_addr.is_empty() {
            return None;
        }
        let threshold_tls = match SplitMxThresholdTlsIdentity::from_env(role) {
            Ok(id) => id,
            Err(err) => {
                eprintln!("WARN: ignoring invalid Split-MX threshold TLS config: {err}");
                None
            }
        };
        let (threshold_cert_bundle, threshold_cert_store) = if role == SplitMxRole::Primary {
            if let Some(ref id) = threshold_tls {
                let cert_out_path = env::var("SPLIT_MX_TLS_CERT_PEM_PATH")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| {
                        let persistent = PathBuf::from("/var/lib/elektrine/mta-state");
                        if persistent.is_dir() {
                            Some(persistent.join("split-mx-fullchain.pem"))
                        } else {
                            Some(PathBuf::from(
                                "/run/elektrine/mta-state/split-mx-fullchain.pem",
                            ))
                        }
                    });
                let initial_certs = cert_out_path.as_ref().and_then(|p| {
                    if !p.exists() {
                        return None;
                    }
                    match fs::read(p)
                        .map_err(|e| format!("read {} failed: {e}", p.display()))
                        .and_then(|pem| {
                            CertificateDer::pem_reader_iter(&mut BufReader::new(pem.as_slice()))
                                .collect::<Result<Vec<_>, _>>()
                                .map_err(|e| format!("parse {} failed: {e}", p.display()))
                        }) {
                        Ok(certs) if !certs.is_empty() => Some(certs),
                        Ok(_) => None,
                        Err(err) => {
                            eprintln!("WARN: ignoring invalid Split-MX cert file: {err}");
                            None
                        }
                    }
                });
                match SplitMxThresholdCertStore::new(id.clone(), initial_certs, cert_out_path) {
                    Ok(store) => {
                        let store = Arc::new(store);
                        let bundle = store.active_bundle();
                        (bundle, Some(store))
                    }
                    Err(err) => {
                        eprintln!("WARN: ignoring invalid Split-MX threshold cert store: {err}");
                        match SplitMxThresholdCertStore::new(id.clone(), None, None) {
                            Ok(empty_store) => (None, Some(Arc::new(empty_store))),
                            Err(_) => (None, None),
                        }
                    }
                }
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        let allow_single_box_fallback = env::var("SPLIT_MX_ALLOW_SINGLE_BOX_FALLBACK")
            .ok()
            .map(|v| {
                !matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off"
                )
            })
            .unwrap_or(true);
        let sealed_record_max_bytes = env::var("SPLIT_MX_SEALED_RECORD_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_SPLIT_MX_SEALED_RECORD_MAX_BYTES);
        Some(Self {
            enabled,
            role,
            peer_addr,
            listen_addr,
            hmac_key,
            threshold_tls,
            threshold_cert_bundle,
            threshold_cert_store,
            allow_single_box_fallback,
            sealed_record_max_bytes,
        })
    }
}

/// Output of `SplitMxPeerClient::complete_handshake_keys`.
pub struct HandshakeTrafficSecrets {
    pub client_hs_secret: [u8; 32],
    pub server_hs_secret: [u8; 32],
}

/// Output of `SplitMxPeerClient::complete_app_keys`.
/// Note: `client_app_key` is NEVER returned; `mx-1` retains ONLY `rk_a` internally!
pub struct AppTrafficSecrets {
    pub server_app_secret: [u8; 32],
    pub client_app_iv: [u8; 12],
}

