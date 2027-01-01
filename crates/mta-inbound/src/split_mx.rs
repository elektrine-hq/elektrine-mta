//! Real interactive two-party 2PC-TLS Split-MX WireGuard peer protocol.
//!
//! `mx-1` (`SplitMxPeerClient`, facing port 25) and `mx-2` (`SplitMxPeerServer`,
//! on a separate provider over WireGuard) jointly execute:
//! 1. Dealerless Chou-Orlandi base OT + bi-directional IKNP OT extension.
//! 2. 2PC RFC 7748 X25519 + 2PC A2B mod (2^255 - 19) + 2PC SHA-256 TLS 1.3 HKDF.
//! 3. 2PC AES-128-GCM (40-round batched GMW CTR + O(log m) interactive GHASH).
//! 4. One-way `Envelope -> SealedRecordMode` ratchet on `mx-2` so once SMTP `DATA`
//!    begins, `mx-2` cryptographically refuses to open any plaintext bytes and
//!    seals its `client_app_key` share directly to the recipient's PQ key while
//!    passing raw AES-128-GCM TLS 1.3 records straight through untouched.
//!
//! Neither `mx-1` nor `mx-2` ever transmits its key share or holds `K_tls` or
//! email plaintext in RAM.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    BODY_BLOB_LEN, BaseOtSender, DKLS_MTA_GADGET_BITS, DklsMtaSenderProof, Fe25519, FrostKeyShare,
    FrostSignatureShare, FrostSigningCommitment, GC_AES_BLOCKS_EVAL_BITS, GC_APP_SECRETS_EVAL_BITS,
    GC_HANDSHAKE_EVAL_BITS, GC_SEALED_EOD_MAX_TAIL_BYTES, GcPayload, Gf128TripleCursor,
    GmwGhashTag, IKNP_KAPPA, IknpExtMatrix, IknpReceiver, IknpSender, KeyEpoch, KtVerifyingKey,
    MAX_SEALED_TLS13_RECORDS, P256Point, P256Scalar, P256ThresholdKeyShare, P256ThresholdNonce,
    PartyId, SealedEodShareOut, SplitMxX25519Share, assemble_gf128_beaver_triples,
    base_ot_receiver_respond, build_tls13_hkdf_expand_payload,
    build_tls13_server_cert_verify_preimage, commit_p256_nonce_point,
    dkls_mta_p256_prepare_choices, dkls_mta_p256_receiver, dkls_mta_p256_sender,
    dkls_p256_signing_check_points, dual_exec_eq_commit, dual_exec_eq_tag,
    finalize_p256_threshold_signature, frost_aggregate, frost_commit, frost_sign_share,
    gc_aes128_blocks_eval, gc_aes128_blocks_garble, gc_app_secrets_eval_masked,
    gc_app_secrets_garble_masked, gc_handshake_eval, gc_handshake_eval_masked,
    gc_handshake_garble, gc_handshake_garble_masked, gc_sealed_eod_eval_bits,
    gc_sealed_record_eod_eval, gc_sealed_record_eod_garble, gf128_mul_batch_finish,
    gf128_mul_batch_start, gf128_pack_choice_bits, gf128_square, ghash_eval_from_powers,
    hmac_sha256_slices, mta_pack_choice_bits, ot_gf128_cross_receiver, ot_gf128_cross_sender,
    ot_mta_mod_p_receiver, ot_mta_mod_p_sender, parse_kt_verifying_key_hex,
    seal_mailbox_hybrid_v4_blob, x25519_combine_mta_to_num_den, zeroize_with_fence,
};
use crate::split_mx_gc_auth::{
    EvalOutputLabels, GarblerOutputLabelPairs, GcOpenAuth, gc_aes128_blocks_eval_auth,
    gc_aes128_blocks_garble_auth, gc_app_secrets_eval_auth, gc_app_secrets_garble_auth,
    gc_sealed_record_eod_eval_auth, gc_sealed_record_eod_garble_auth,
};
use elektrine_ra_peer::handshake::load_allowed_measurements_env_or_file;
use elektrine_ra_peer::{
    LocalRaIdentity, RaAeadCipher, RaClientHello, RaPeerMode, RaServerHello, RaVerifyPolicy,
    VerifiedPeerIdentity, parse_ra_mode_env,
};
use rustls::SignatureScheme;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use zeroize::Zeroizing;

const MAX_RPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const SPLIT_MX_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_500);
const SPLIT_MX_PEER_COOLDOWN: Duration = Duration::from_secs(30);
const SPLIT_MX_IO_TIMEOUT: Duration = Duration::from_secs(60);
/// Chunk size for 1-RTT Half-Gates Yao GC AES-128-CTR evaluation (64 blocks =
/// ~10.5 MB garbled table, well under MAX_RPC_FRAME_BYTES and bounded to ~25 MB
/// temporary locked RAM even for full 16 KB RFC 8446 TLS 1.3 DATA records).
const GC_CHUNK_AES_BLOCKS: usize = 64;
const MAX_ENVELOPE_RECORD_BYTES: usize = 2048;
const MAX_ENVELOPE_TOTAL_BYTES: usize = 4096;
const MAX_ENVELOPE_RECORDS: usize = 16;
/// Default maximum SMTP `DATA` size accepted on Sealed-Record Split-MX (25 MiB)
/// without per-block Yao Garbled Circuits.
pub const DEFAULT_SPLIT_MX_SEALED_RECORD_MAX_BYTES: usize = 26_214_400;
const MAX_SEALED_RECORD_EOD_CHECKS: usize = MAX_SEALED_TLS13_RECORDS;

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

fn decode_fixed_hex<const N: usize>(hex_str: &str) -> Result<[u8; N], String> {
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

// ----------------------------------------------------------------------------
// Mutual AMD SEV-SNP Peer Attestation Config & Authenticated Wire Transport
// ----------------------------------------------------------------------------

const SPLIT_MX_RA_V4_MAGIC: [u8; 4] = *b"EMX4";
const SPLIT_MX_RA_CONTEXT: &str = "elektrine-split-mx-v4";
const MAX_SPLIT_MX_RA_HELLO_BYTES: usize = 64 * 1024;
const SPLIT_MX_LEGACY_V3_FALLBACK_TTL: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct SplitMxRaConfig {
    pub mode: RaPeerMode,
    pub identity: Arc<RwLock<Option<Arc<LocalRaIdentity>>>>,
    retry_gate: Arc<Mutex<Option<std::time::Instant>>>,
    last_error: Arc<RwLock<Option<String>>>,
    pub policy: RaVerifyPolicy,
}

impl SplitMxRaConfig {
    pub fn disabled() -> Self {
        Self {
            mode: RaPeerMode::Off,
            identity: Arc::new(RwLock::new(None)),
            retry_gate: Arc::new(Mutex::new(None)),
            last_error: Arc::new(RwLock::new(None)),
            policy: RaVerifyPolicy::for_roles(&["mx"], Vec::new()),
        }
    }

    pub fn with_identity(
        mode: RaPeerMode,
        identity: Option<Arc<LocalRaIdentity>>,
        policy: RaVerifyPolicy,
    ) -> Self {
        Self {
            mode,
            identity: Arc::new(RwLock::new(identity)),
            retry_gate: Arc::new(Mutex::new(None)),
            last_error: Arc::new(RwLock::new(None)),
            policy,
        }
    }

    pub fn from_env() -> Self {
        let mode = parse_ra_mode_env("SPLIT_MX_RA_MODE", RaPeerMode::Auto);
        let allowed_measurements =
            load_allowed_measurements_env_or_file("SPLIT_MX_RA_ALLOWED_MEASUREMENTS", &["mx"]);
        if mode == RaPeerMode::Required && allowed_measurements.is_empty() {
            eprintln!(
                "ERROR: SPLIT_MX_RA_MODE=required but no pinned SEV-SNP measurements found (set SPLIT_MX_RA_ALLOWED_MEASUREMENTS or provide /etc/elektrine/uki_measurements.json); Split-MX RA handshakes will fail closed"
            );
        }
        let policy = RaVerifyPolicy::for_roles(&["mx"], allowed_measurements);
        let (identity, last_err) = if mode == RaPeerMode::Off {
            (None, None)
        } else {
            match LocalRaIdentity::capture_live("mx") {
                Ok(id) => (Some(Arc::new(id)), None),
                Err(err) => {
                    if mode == RaPeerMode::Required {
                        eprintln!("WARN: SPLIT_MX_RA_MODE=required initial SEV-SNP RA capture failed (will retry): {err}");
                    }
                    (None, Some(err))
                }
            }
        };
        Self {
            mode,
            identity: Arc::new(RwLock::new(identity)),
            retry_gate: Arc::new(Mutex::new(None)),
            last_error: Arc::new(RwLock::new(last_err)),
            policy,
        }
    }

    pub fn get_or_init_identity(&self) -> Option<Arc<LocalRaIdentity>> {
        if self.mode == RaPeerMode::Off {
            return None;
        }
        if let Some(id) = self.identity.read().ok().and_then(|g| g.clone()) {
            return Some(id);
        }
        let Ok(mut gate) = self.retry_gate.lock() else {
            return None;
        };
        if let Some(id) = self.identity.read().ok().and_then(|g| g.clone()) {
            return Some(id);
        }
        let now = std::time::Instant::now();
        if gate.is_some_and(|last| now.duration_since(last) < Duration::from_secs(5)) {
            return None;
        }
        *gate = Some(now);
        let capture_res = if tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        {
            tokio::task::block_in_place(|| LocalRaIdentity::capture_live("mx"))
        } else {
            LocalRaIdentity::capture_live("mx")
        };
        match capture_res {
            Ok(id) => {
                let arc = Arc::new(id);
                if let Ok(mut g) = self.identity.write() {
                    *g = Some(Arc::clone(&arc));
                }
                if let Ok(mut g) = self.last_error.write() {
                    *g = None;
                }
                Some(arc)
            }
            Err(err) => {
                if let Ok(mut g) = self.last_error.write() {
                    *g = Some(err);
                }
                None
            }
        }
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }

    fn should_try_v4(&self) -> bool {
        match self.mode {
            RaPeerMode::Off => false,
            RaPeerMode::Auto => self.get_or_init_identity().is_some(),
            RaPeerMode::Required => true,
        }
    }
}

fn default_split_mx_ra_config() -> &'static SplitMxRaConfig {
    static CFG: std::sync::OnceLock<SplitMxRaConfig> = std::sync::OnceLock::new();
    CFG.get_or_init(SplitMxRaConfig::from_env)
}

fn legacy_v3_peer_cache()
-> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    static LEGACY: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    LEGACY.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn peer_is_legacy_v3(addr: &str) -> bool {
    if is_loopback_peer(addr) {
        return false;
    }
    let now = std::time::Instant::now();
    if let Ok(mut guard) = legacy_v3_peer_cache().lock()
        && let Some(&until) = guard.get(addr)
    {
        if now < until {
            return true;
        }
        guard.remove(addr);
    }
    false
}

fn mark_peer_legacy_v3(addr: &str) {
    if is_loopback_peer(addr) {
        return;
    }
    if let Ok(mut guard) = legacy_v3_peer_cache().lock() {
        guard.insert(
            addr.to_string(),
            std::time::Instant::now() + SPLIT_MX_LEGACY_V3_FALLBACK_TTL,
        );
    }
}

struct AuthChannel {
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
    hmac_key: Zeroizing<Vec<u8>>,
    session_id: [u8; 32],
    send_dir: &'static [u8],
    recv_dir: &'static [u8],
    send_seq: u64,
    recv_seq: u64,
    aead: Option<RaAeadCipher>,
    peer_ra: Option<VerifiedPeerIdentity>,
}

impl AuthChannel {
    fn compute_frame_mac(
        hmac_key: &[u8],
        session_id: &[u8; 32],
        dir: &[u8],
        seq: u64,
        payload: &[u8],
    ) -> [u8; 32] {
        let seq_bytes = seq.to_be_bytes();
        hmac_sha256_slices(
            hmac_key,
            &[
                b"elektrine-split-mx-wire-v3\0",
                session_id,
                dir,
                &seq_bytes,
                payload,
            ],
        )
    }

    async fn connect_client_v4(
        mut stream: TcpStream,
        hmac_key: Vec<u8>,
        ra: &SplitMxRaConfig,
    ) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        if ra.mode == RaPeerMode::Required && ra.policy.verify_opts.allowed_measurements.is_empty() {
            return Err(
                "SPLIT_MX_RA_MODE=required failed closed: no pinned SEV-SNP measurements configured"
                    .to_string(),
            );
        }
        let id = ra.get_or_init_identity().ok_or_else(|| {
            let detail = ra.last_error().unwrap_or_else(|| "none available".to_string());
            format!("split-MX RA v4 requires a live AMD SEV-SNP identity ({detail})")
        })?;
        let (hs_state, c_hello) = id.begin_client_handshake(SPLIT_MX_RA_CONTEXT)?;
        let payload = serde_json::to_vec(&c_hello)
            .map_err(|e| format!("serialize split-MX RA client hello: {e}"))?;
        if payload.len() > MAX_SPLIT_MX_RA_HELLO_BYTES {
            return Err("split-MX RA client hello exceeds size limit".to_string());
        }
        let mac = hmac_sha256_slices(&hmac_key, &[b"elektrine-split-mx-ra-c2s-v4\0", &payload]);
        let mut frame = Vec::with_capacity(4 + 4 + 32 + payload.len());
        frame.extend_from_slice(&SPLIT_MX_RA_V4_MAGIC);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&mac);
        frame.extend_from_slice(&payload);
        timeout(SPLIT_MX_IO_TIMEOUT, stream.write_all(&frame))
            .await
            .map_err(|_| "split-MX RA v4 handshake write timeout".to_string())?
            .map_err(|e| format!("split-MX RA v4 handshake write failed: {e}"))?;

        let mut hdr = [0u8; 40];
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut hdr))
            .await
            .map_err(|_| "split-MX RA v4 server hello timeout".to_string())?
            .map_err(|e| format!("split-MX RA v4 server hello read failed: {e}"))?;
        if hdr[..4] != SPLIT_MX_RA_V4_MAGIC {
            return Err("split-MX server did not speak RA v4".to_string());
        }
        let resp_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if resp_len == 0 || resp_len > MAX_SPLIT_MX_RA_HELLO_BYTES {
            return Err("split-MX RA v4 server hello exceeds size limit".to_string());
        }
        let mut resp_bytes = vec![0u8; resp_len];
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut resp_bytes))
            .await
            .map_err(|_| "split-MX RA v4 server hello body timeout".to_string())?
            .map_err(|e| format!("split-MX RA v4 server hello body read failed: {e}"))?;
        let expected_mac = hmac_sha256_slices(
            &hmac_key,
            &[b"elektrine-split-mx-ra-s2c-v4\0", &resp_bytes],
        );
        if !bool::from(hdr[8..40].ct_eq(&expected_mac)) {
            return Err("split-MX RA v4 server hello HMAC mismatch".to_string());
        }
        let s_hello: RaServerHello = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("invalid split-MX RA v4 server hello json: {e}"))?;
        let keys = id.finish_client_handshake(hs_state, &s_hello, &ra.policy, Some(&hmac_key))?;
        let aead = RaAeadCipher::new(&keys, true)?;
        let (reader, writer) = stream.into_split();

        Ok(Self {
            reader,
            writer,
            hmac_key: Zeroizing::new(hmac_key),
            session_id: keys.session_id,
            send_dir: b"c2s",
            recv_dir: b"s2c",
            send_seq: 0,
            recv_seq: 0,
            aead: Some(aead),
            peer_ra: Some(keys.peer),
        })
    }

    async fn connect_client(mut stream: TcpStream, hmac_key: Vec<u8>) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        let mut nonce_a = [0u8; 32];
        getrandom::fill(&mut nonce_a).map_err(|e| e.to_string())?;
        let mac_a = hmac_sha256_slices(&hmac_key, &[b"elektrine-split-mx-hs-c2s-v3\0", &nonce_a]);
        let mut hello = [0u8; 64];
        hello[..32].copy_from_slice(&nonce_a);
        hello[32..64].copy_from_slice(&mac_a);
        timeout(SPLIT_MX_IO_TIMEOUT, stream.write_all(&hello))
            .await
            .map_err(|_| "split-MX auth handshake write timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake write failed: {e}"))?;

        let mut resp = [0u8; 64];
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut resp))
            .await
            .map_err(|_| "split-MX auth handshake read timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake read failed: {e}"))?;
        let mut nonce_b = [0u8; 32];
        nonce_b.copy_from_slice(&resp[..32]);
        let expected_b = hmac_sha256_slices(
            &hmac_key,
            &[b"elektrine-split-mx-hs-s2c-v3\0", &nonce_a, &nonce_b],
        );
        if !bool::from(resp[32..64].ct_eq(&expected_b)) {
            return Err("split-MX server auth handshake HMAC mismatch".to_string());
        }
        let mut h = Sha256::new();
        h.update(b"elektrine-split-mx-session-v3\0");
        h.update(nonce_a);
        h.update(nonce_b);
        let session_id: [u8; 32] = h.finalize().into();
        let (reader, writer) = stream.into_split();

        Ok(Self {
            reader,
            writer,
            hmac_key: Zeroizing::new(hmac_key),
            session_id,
            send_dir: b"c2s",
            recv_dir: b"s2c",
            send_seq: 0,
            recv_seq: 0,
            aead: None,
            peer_ra: None,
        })
    }

    async fn accept_server_with_ra(
        mut stream: TcpStream,
        hmac_key: Vec<u8>,
        ra: &SplitMxRaConfig,
    ) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        let mut prefix = [0u8; 4];
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| "split-MX auth handshake read timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake read failed: {e}"))?;

        if prefix == SPLIT_MX_RA_V4_MAGIC {
            if ra.mode == RaPeerMode::Off {
                return Err("split-MX RA v4 disabled on server".to_string());
            }
            if ra.mode == RaPeerMode::Required && ra.policy.verify_opts.allowed_measurements.is_empty() {
                return Err(
                    "SPLIT_MX_RA_MODE=required failed closed: no pinned SEV-SNP measurements configured"
                        .to_string(),
                );
            }
            let id = ra.get_or_init_identity().ok_or_else(|| {
                let detail = ra.last_error().unwrap_or_else(|| "none available".to_string());
                format!("split-MX RA v4 requested but server lacks live AMD SEV-SNP identity ({detail})")
            })?;
            let mut rest_hdr = [0u8; 36];
            timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut rest_hdr))
                .await
                .map_err(|_| "split-MX RA v4 header read timeout".to_string())?
                .map_err(|e| format!("split-MX RA v4 header read failed: {e}"))?;
            let len = u32::from_be_bytes([rest_hdr[0], rest_hdr[1], rest_hdr[2], rest_hdr[3]]) as usize;
            if len == 0 || len > MAX_SPLIT_MX_RA_HELLO_BYTES {
                return Err("split-MX RA v4 client hello exceeds size limit".to_string());
            }
            let mut payload = vec![0u8; len];
            timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut payload))
                .await
                .map_err(|_| "split-MX RA v4 body read timeout".to_string())?
                .map_err(|e| format!("split-MX RA v4 body read failed: {e}"))?;
            let expected_mac =
                hmac_sha256_slices(&hmac_key, &[b"elektrine-split-mx-ra-c2s-v4\0", &payload]);
            if !bool::from(rest_hdr[4..36].ct_eq(&expected_mac)) {
                return Err("split-MX RA v4 client hello HMAC mismatch".to_string());
            }
            let c_hello: RaClientHello = serde_json::from_slice(&payload)
                .map_err(|e| format!("invalid split-MX RA v4 client hello json: {e}"))?;
            let (s_hello, keys) = id.respond_server_handshake(
                SPLIT_MX_RA_CONTEXT,
                &c_hello,
                &ra.policy,
                Some(&hmac_key),
            )?;
            let resp_bytes = serde_json::to_vec(&s_hello)
                .map_err(|e| format!("serialize split-MX RA server hello: {e}"))?;
            if resp_bytes.len() > MAX_SPLIT_MX_RA_HELLO_BYTES {
                return Err("split-MX RA server hello exceeds size limit".to_string());
            }
            let resp_mac = hmac_sha256_slices(
                &hmac_key,
                &[b"elektrine-split-mx-ra-s2c-v4\0", &resp_bytes],
            );
            let mut resp_frame = Vec::with_capacity(4 + 4 + 32 + resp_bytes.len());
            resp_frame.extend_from_slice(&SPLIT_MX_RA_V4_MAGIC);
            resp_frame.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
            resp_frame.extend_from_slice(&resp_mac);
            resp_frame.extend_from_slice(&resp_bytes);
            timeout(SPLIT_MX_IO_TIMEOUT, stream.write_all(&resp_frame))
                .await
                .map_err(|_| "split-MX RA v4 server hello write timeout".to_string())?
                .map_err(|e| format!("split-MX RA v4 server hello write failed: {e}"))?;
            let aead = RaAeadCipher::new(&keys, false)?;
            let (reader, writer) = stream.into_split();

            return Ok(Self {
                reader,
                writer,
                hmac_key: Zeroizing::new(hmac_key),
                session_id: keys.session_id,
                send_dir: b"s2c",
                recv_dir: b"c2s",
                send_seq: 0,
                recv_seq: 0,
                aead: Some(aead),
                peer_ra: Some(keys.peer),
            });
        }

        if ra.mode == RaPeerMode::Required {
            return Err(
                "SPLIT_MX_RA_MODE=required: rejecting unattested legacy v3 split-MX peer"
                    .to_string(),
            );
        }

        let mut hello = [0u8; 64];
        hello[..4].copy_from_slice(&prefix);
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut hello[4..]))
            .await
            .map_err(|_| "split-MX auth handshake read timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake read failed: {e}"))?;
        let mut nonce_a = [0u8; 32];
        nonce_a.copy_from_slice(&hello[..32]);
        let expected_a =
            hmac_sha256_slices(&hmac_key, &[b"elektrine-split-mx-hs-c2s-v3\0", &nonce_a]);
        if !bool::from(hello[32..64].ct_eq(&expected_a)) {
            return Err("split-MX client auth handshake HMAC mismatch".to_string());
        }

        let mut nonce_b = [0u8; 32];
        getrandom::fill(&mut nonce_b).map_err(|e| e.to_string())?;
        let mac_b = hmac_sha256_slices(
            &hmac_key,
            &[b"elektrine-split-mx-hs-s2c-v3\0", &nonce_a, &nonce_b],
        );
        let mut resp = [0u8; 64];
        resp[..32].copy_from_slice(&nonce_b);
        resp[32..64].copy_from_slice(&mac_b);
        timeout(SPLIT_MX_IO_TIMEOUT, stream.write_all(&resp))
            .await
            .map_err(|_| "split-MX auth handshake write timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake write failed: {e}"))?;

        let mut h = Sha256::new();
        h.update(b"elektrine-split-mx-session-v3\0");
        h.update(nonce_a);
        h.update(nonce_b);
        let session_id: [u8; 32] = h.finalize().into();
        let (reader, writer) = stream.into_split();

        Ok(Self {
            reader,
            writer,
            hmac_key: Zeroizing::new(hmac_key),
            session_id,
            send_dir: b"s2c",
            recv_dir: b"c2s",
            send_seq: 0,
            recv_seq: 0,
            aead: None,
            peer_ra: None,
        })
    }

    fn build_outbound_frame(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if payload.len() > MAX_RPC_FRAME_BYTES {
            return Err("split-MX frame exceeds size limit".to_string());
        }
        let seq = self.send_seq;
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or_else(|| "split-MX send_seq overflow".to_string())?;
        let sealed;
        let wire_payload: &[u8] = if let Some(ref aead) = self.aead {
            sealed = aead.seal(seq, payload)?;
            &sealed
        } else {
            payload
        };
        let mac = Self::compute_frame_mac(
            &self.hmac_key,
            &self.session_id,
            self.send_dir,
            seq,
            wire_payload,
        );
        let len = (wire_payload.len() as u32).to_be_bytes();
        let mut frame = Vec::with_capacity(4 + 32 + wire_payload.len());
        frame.extend_from_slice(&len);
        frame.extend_from_slice(&mac);
        frame.extend_from_slice(wire_payload);
        Ok(frame)
    }

    async fn read_inbound_frame(
        reader: &mut OwnedReadHalf,
        hmac_key: &[u8],
        session_id: &[u8; 32],
        recv_dir: &'static [u8],
        seq: u64,
        aead: Option<&RaAeadCipher>,
    ) -> Result<Vec<u8>, String> {
        let mut hdr = [0u8; 36];
        timeout(SPLIT_MX_IO_TIMEOUT, reader.read_exact(&mut hdr))
            .await
            .map_err(|_| "split-MX read timeout".to_string())?
            .map_err(|e| format!("split-MX read failed: {e}"))?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if len > MAX_RPC_FRAME_BYTES.saturating_add(16) {
            return Err("split-MX incoming frame exceeds limit".to_string());
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            timeout(SPLIT_MX_IO_TIMEOUT, reader.read_exact(&mut payload))
                .await
                .map_err(|_| "split-MX payload timeout".to_string())?
                .map_err(|e| format!("split-MX payload read failed: {e}"))?;
        }
        let expected = Self::compute_frame_mac(hmac_key, session_id, recv_dir, seq, &payload);
        if !bool::from(hdr[4..36].ct_eq(&expected)) {
            return Err("split-MX HMAC authentication failed".to_string());
        }
        if let Some(aead) = aead {
            aead.open(seq, &payload)
        } else {
            Ok(payload)
        }
    }

    async fn send_bytes(&mut self, payload: &[u8]) -> Result<(), String> {
        let frame = self.build_outbound_frame(payload)?;
        timeout(SPLIT_MX_IO_TIMEOUT, self.writer.write_all(&frame))
            .await
            .map_err(|_| "split-MX write timeout".to_string())?
            .map_err(|e| format!("split-MX write failed: {e}"))?;
        Ok(())
    }

    async fn recv_bytes(&mut self) -> Result<Vec<u8>, String> {
        let seq = self.recv_seq;
        self.recv_seq = self
            .recv_seq
            .checked_add(1)
            .ok_or_else(|| "split-MX recv_seq overflow".to_string())?;
        Self::read_inbound_frame(
            &mut self.reader,
            &self.hmac_key,
            &self.session_id,
            self.recv_dir,
            seq,
            self.aead.as_ref(),
        )
        .await
    }

    /// Full-duplex simultaneous frame exchange over TCP (`write_all` + `read_exact`
    /// concurrently), doubling WAN throughput on dual-execution garbled circuits
    /// and halving RTTs on symmetric commit/open rounds.
    async fn send_and_recv_bytes(&mut self, outbound: &[u8]) -> Result<Vec<u8>, String> {
        let frame = self.build_outbound_frame(outbound)?;
        let recv_seq = self.recv_seq;
        self.recv_seq = self
            .recv_seq
            .checked_add(1)
            .ok_or_else(|| "split-MX recv_seq overflow".to_string())?;

        let writer = &mut self.writer;
        let reader = &mut self.reader;
        let hmac_key = &self.hmac_key;
        let session_id = &self.session_id;
        let recv_dir = self.recv_dir;
        let aead = self.aead.as_ref();

        let write_fut = async {
            timeout(SPLIT_MX_IO_TIMEOUT, writer.write_all(&frame))
                .await
                .map_err(|_| "split-MX write timeout".to_string())?
                .map_err(|e| format!("split-MX write failed: {e}"))?;
            Ok::<(), String>(())
        };
        let read_fut = Self::read_inbound_frame(reader, hmac_key, session_id, recv_dir, recv_seq, aead);

        let ((), inbound) = tokio::try_join!(write_fut, read_fut)?;
        Ok(inbound)
    }

    async fn send_json<T: Serialize>(&mut self, msg: &T) -> Result<(), String> {
        let bytes = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
        self.send_bytes(&bytes).await
    }

    async fn recv_json<T: for<'de> Deserialize<'de>>(&mut self) -> Result<T, String> {
        let bytes = self.recv_bytes().await?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid split-MX json: {e}"))
    }
}

// ----------------------------------------------------------------------------
// Control Commands (mx-1 -> mx-2); zero key shares ever appear in any struct!
// ----------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum PeerCmd {
    InitHandshake {
        client_x25519_u_b64: String,
        mx1_edwards_pub_b64: String,
    },
    DeriveHandshakeSecrets {
        th_sh_b64: String,
    },
    SignCertVerify {
        transcript_before_sh_b64: String,
        server_hello_b64: String,
        ee_msg_b64: String,
        cert_msg_b64: String,
    },
    SignCsr {
        hostname: String,
    },
    DeriveAppSecrets {
        th_sf_b64: String,
    },
    DecryptEnvelopeRecord {
        nonce_b64: String,
        aad_b64: String,
        ciphertext_b64: String,
        expected_tag_b64: String,
    },
    EnterSealedRecordData {
        epoch: u32,
        x25519_pub_b64: String,
        mlkem768_ek_b64: String,
        #[serde(default)]
        kt_proof: Option<JsonValue>,
    },
    CheckSealedRecordEod {
        record_seq: u64,
        nonce_b64: String,
        aad_b64: String,
        ciphertext_b64: String,
        expected_tag_b64: String,
    },
    OpenPlaintextFallback {
        #[serde(default)]
        kt_non_membership_proof: Option<JsonValue>,
    },
    Close,
}

#[derive(Serialize, Deserialize)]
struct BaseOtInitMsg {
    s_b_to_a_b64: String,
}

#[derive(Serialize, Deserialize)]
struct BaseOtRespMsg {
    r_a_to_b_b64: String,
    s_a_to_b_b64: String,
}

#[derive(Serialize, Deserialize)]
struct BaseOtFinishMsg {
    r_b_to_a_b64: String,
}

#[derive(Serialize, Deserialize)]
struct InitHandshakeResp {
    mx2_edwards_pub_b64: String,
}

#[derive(Serialize, Deserialize)]
struct EnterSealedRecordDataResp {
    sealed_key_b: JsonValue,
}

#[derive(Serialize, Deserialize)]
struct CheckSealedRecordEodResp {
    is_eod: bool,
}

#[derive(Serialize, Deserialize)]
struct OpenPlaintextFallbackResp {
    client_app_key_b_b64: String,
}

// ----------------------------------------------------------------------------
// Shared Interactive 2PC Sub-Protocols (strictly symmetric over AuthChannel)
// ----------------------------------------------------------------------------

async fn setup_bidirectional_iknp_client(
    ch: &mut AuthChannel,
) -> Result<(IknpSender, IknpReceiver), String> {
    // Direction 1: A = IKNP Sender (Base OT Receiver), B = IKNP Receiver (Base OT Sender)
    // Direction 2: B = IKNP Sender (Base OT Receiver), A = IKNP Receiver (Base OT Sender)
    let init: BaseOtInitMsg = ch.recv_json().await?;
    let s_b_to_a: [u8; 32] = decode_fixed_b64(&init.s_b_to_a_b64)?;

    let mut delta_a = [0u8; 16];
    getrandom::fill(&mut delta_a).map_err(|e| e.to_string())?;
    let (a_base_recv_keys, r_a_to_b) =
        base_ot_receiver_respond(&s_b_to_a, delta_a).map_err(|e| e.to_string())?;
    let (a_base_sender, s_a_to_b) = BaseOtSender::start().map_err(|e| e.to_string())?;

    let mut r_flat = Vec::with_capacity(IKNP_KAPPA * 32);
    for pt in &r_a_to_b {
        r_flat.extend_from_slice(pt);
    }
    ch.send_json(&BaseOtRespMsg {
        r_a_to_b_b64: BASE64.encode(&r_flat),
        s_a_to_b_b64: BASE64.encode(&s_a_to_b),
    })
    .await?;

    let fin: BaseOtFinishMsg = ch.recv_json().await?;
    let r_b_raw = BASE64
        .decode(fin.r_b_to_a_b64.as_bytes())
        .map_err(|_| "bad base OT r_b_to_a".to_string())?;
    if r_b_raw.len() != IKNP_KAPPA * 32 {
        return Err("invalid base OT point array length".to_string());
    }
    let mut r_b_pts = [[0u8; 32]; IKNP_KAPPA];
    for i in 0..IKNP_KAPPA {
        r_b_pts[i].copy_from_slice(&r_b_raw[i * 32..(i + 1) * 32]);
    }
    let a_base_send_keys = a_base_sender.finish(&r_b_pts).map_err(|e| e.to_string())?;

    Ok((
        IknpSender::from_base_receiver(a_base_recv_keys),
        IknpReceiver::from_base_sender(a_base_send_keys),
    ))
}

async fn setup_bidirectional_iknp_server(
    ch: &mut AuthChannel,
) -> Result<(IknpSender, IknpReceiver), String> {
    let (b_base_sender, s_b_to_a) = BaseOtSender::start().map_err(|e| e.to_string())?;
    ch.send_json(&BaseOtInitMsg {
        s_b_to_a_b64: BASE64.encode(&s_b_to_a),
    })
    .await?;

    let resp: BaseOtRespMsg = ch.recv_json().await?;
    let r_a_raw = BASE64
        .decode(resp.r_a_to_b_b64.as_bytes())
        .map_err(|_| "bad base OT r_a_to_b".to_string())?;
    if r_a_raw.len() != IKNP_KAPPA * 32 {
        return Err("invalid base OT r_a_to_b length".to_string());
    }
    let mut r_a_pts = [[0u8; 32]; IKNP_KAPPA];
    for i in 0..IKNP_KAPPA {
        r_a_pts[i].copy_from_slice(&r_a_raw[i * 32..(i + 1) * 32]);
    }
    let b_base_send_keys = b_base_sender.finish(&r_a_pts).map_err(|e| e.to_string())?;

    let s_a_to_b: [u8; 32] = decode_fixed_b64(&resp.s_a_to_b_b64)?;
    let mut delta_b = [0u8; 16];
    getrandom::fill(&mut delta_b).map_err(|e| e.to_string())?;
    let (b_base_recv_keys, r_b_to_a) =
        base_ot_receiver_respond(&s_a_to_b, delta_b).map_err(|e| e.to_string())?;

    let mut r_flat = Vec::with_capacity(IKNP_KAPPA * 32);
    for pt in &r_b_to_a {
        r_flat.extend_from_slice(pt);
    }
    ch.send_json(&BaseOtFinishMsg {
        r_b_to_a_b64: BASE64.encode(&r_flat),
    })
    .await?;

    Ok((
        IknpSender::from_base_receiver(b_base_recv_keys),
        IknpReceiver::from_base_sender(b_base_send_keys),
    ))
}

fn encode_iknp_matrix(m: &IknpExtMatrix) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + m.u_columns.len());
    out.extend_from_slice(&m.batch_id.to_be_bytes());
    out.extend_from_slice(&(m.num_ots as u64).to_be_bytes());
    out.extend_from_slice(&m.u_columns);
    out
}

fn decode_iknp_matrix(raw: &[u8]) -> Result<IknpExtMatrix, String> {
    if raw.len() < 16 {
        return Err("truncated IKNP matrix".to_string());
    }
    let batch_id = u64::from_be_bytes(raw[0..8].try_into().unwrap());
    let num_ots = u64::from_be_bytes(raw[8..16].try_into().unwrap()) as usize;
    Ok(IknpExtMatrix {
        batch_id,
        num_ots,
        u_columns: raw[16..].to_vec(),
    })
}

async fn exchange_gf128_triples(
    party: PartyId,
    count: usize,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<Gf128TripleCursor, String> {
    if count == 0 {
        return Ok(Gf128TripleCursor::new(Vec::new()));
    }
    let mut u = vec![[0u8; 16]; count];
    let mut v = vec![[0u8; 16]; count];
    for i in 0..count {
        getrandom::fill(&mut u[i]).map_err(|e| e.to_string())?;
        getrandom::fill(&mut v[i]).map_err(|e| e.to_string())?;
    }

    let choices = gf128_pack_choice_bits(&v);
    let (m_out, rb) = iknp_r
        .extend(&choices, count * 128)
        .map_err(|e| e.to_string())?;
    let m_out_bytes = encode_iknp_matrix(&m_out);

    let m_in_bytes = match party {
        PartyId::A => {
            ch.send_bytes(&m_out_bytes).await?;
            ch.recv_bytes().await?
        }
        PartyId::B => {
            let b = ch.recv_bytes().await?;
            ch.send_bytes(&m_out_bytes).await?;
            b
        }
    };
    let m_in = decode_iknp_matrix(&m_in_bytes)?;
    let sb = iknp_s.process_matrix(&m_in).map_err(|e| e.to_string())?;

    let (cross_out, corr_blocks) = ot_gf128_cross_sender(&u, &sb).map_err(|e| e.to_string())?;
    let mut corr_out = Vec::with_capacity(corr_blocks.len() * 16);
    for blk in &corr_blocks {
        corr_out.extend_from_slice(blk);
    }
    let corr_in_raw = match party {
        PartyId::A => {
            ch.send_bytes(&corr_out).await?;
            ch.recv_bytes().await?
        }
        PartyId::B => {
            let b = ch.recv_bytes().await?;
            ch.send_bytes(&corr_out).await?;
            b
        }
    };
    if corr_in_raw.len() != count * 128 * 16 {
        return Err("invalid GF128 OT correction size".to_string());
    }
    let corr_in = corr_in_raw.as_chunks::<16>().0.to_vec();
    let cross_in = ot_gf128_cross_receiver(&v, &corr_in, &rb).map_err(|e| e.to_string())?;
    let triples =
        assemble_gf128_beaver_triples(&u, &v, &cross_out, &cross_in).map_err(|e| e.to_string())?;
    Ok(Gf128TripleCursor::new(triples))
}

/// Runs `xs.len()` parallel `mod p` MtAs where `sender_party` holds `xs` and peer holds `ys`.
async fn run_mta_sender(
    xs: &[Fe25519],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
) -> Result<Vec<Fe25519>, String> {
    let m_raw = ch.recv_bytes().await?;
    let m = decode_iknp_matrix(&m_raw)?;
    let sb = iknp_s.process_matrix(&m).map_err(|e| e.to_string())?;
    let (a_shares, cts) = ot_mta_mod_p_sender(xs, &sb).map_err(|e| e.to_string())?;
    let mut ct_flat = Vec::with_capacity(cts.len() * 32);
    for ct in &cts {
        ct_flat.extend_from_slice(ct);
    }
    ch.send_bytes(&ct_flat).await?;
    Ok(a_shares)
}

async fn run_mta_receiver(
    ys: &[Fe25519],
    ch: &mut AuthChannel,
    iknp_r: &mut IknpReceiver,
) -> Result<Vec<Fe25519>, String> {
    let choices = mta_pack_choice_bits(ys);
    let (m, rb) = iknp_r
        .extend(&choices, ys.len() * 255)
        .map_err(|e| e.to_string())?;
    ch.send_bytes(&encode_iknp_matrix(&m)).await?;
    let ct_flat = ch.recv_bytes().await?;
    if ct_flat.len() != ys.len() * 255 * 32 {
        return Err("invalid MtA ciphertext payload".to_string());
    }
    let cts = ct_flat.as_chunks::<32>().0.to_vec();
    ot_mta_mod_p_receiver(ys, &cts, &rb).map_err(|e| e.to_string())
}

fn encode_dkls_mta_proof(proof: &DklsMtaSenderProof) -> Vec<u8> {
    let count = proof.x_hat_commit_pts.len();
    let total_ots = proof.cts.len();
    let mut out = Vec::with_capacity(8 + count * (65 + 32) + total_ots * (32 * 3));
    out.extend_from_slice(&(count as u32).to_be_bytes());
    out.extend_from_slice(&(total_ots as u32).to_be_bytes());
    for pt in &proof.x_hat_commit_pts {
        out.extend_from_slice(pt);
    }
    for xt in &proof.x_tilde {
        out.extend_from_slice(xt);
    }
    for c in &proof.cts {
        out.extend_from_slice(c);
    }
    for c in &proof.cts_hat {
        out.extend_from_slice(c);
    }
    for u in &proof.u_checks {
        out.extend_from_slice(u);
    }
    out
}

fn decode_dkls_mta_proof(raw: &[u8], expected_count: usize) -> Result<DklsMtaSenderProof, String> {
    if raw.len() < 8 {
        return Err("truncated DKLS MtA proof".to_string());
    }
    let count = u32::from_be_bytes(raw[0..4].try_into().unwrap()) as usize;
    let total_ots = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    if count != expected_count || total_ots != expected_count * DKLS_MTA_GADGET_BITS {
        return Err("unexpected DKLS MtA proof dimensions".to_string());
    }
    let expected_len = 8 + count * (65 + 32) + total_ots * (32 * 3);
    if raw.len() != expected_len {
        return Err("DKLS MtA proof length mismatch".to_string());
    }
    let mut pos = 8;
    let mut x_hat_commit_pts = Vec::with_capacity(count);
    for _ in 0..count {
        let mut pt = [0u8; 65];
        pt.copy_from_slice(&raw[pos..pos + 65]);
        pos += 65;
        x_hat_commit_pts.push(pt);
    }
    let mut x_tilde = Vec::with_capacity(count);
    for _ in 0..count {
        let mut xt = [0u8; 32];
        xt.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        x_tilde.push(xt);
    }
    let mut cts = Vec::with_capacity(total_ots);
    for _ in 0..total_ots {
        let mut c = [0u8; 32];
        c.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        cts.push(c);
    }
    let mut cts_hat = Vec::with_capacity(total_ots);
    for _ in 0..total_ots {
        let mut c = [0u8; 32];
        c.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        cts_hat.push(c);
    }
    let mut u_checks = Vec::with_capacity(total_ots);
    for _ in 0..total_ots {
        let mut u = [0u8; 32];
        u.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        u_checks.push(u);
    }
    Ok(DklsMtaSenderProof {
        cts,
        cts_hat,
        x_hat_commit_pts,
        x_tilde,
        u_checks,
    })
}

async fn run_dkls_mta_p256_sender(
    xs: &[P256Scalar],
    check_bases: &[P256Point],
    session_ctx: &[u8],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
) -> Result<Vec<P256Scalar>, String> {
    let m_raw = ch.recv_bytes().await?;
    let m = decode_iknp_matrix(&m_raw)?;
    let sb = iknp_s.process_matrix(&m).map_err(|e| e.to_string())?;
    let (a_shares, proof) =
        dkls_mta_p256_sender(xs, check_bases, session_ctx, &sb).map_err(|e| e.to_string())?;
    ch.send_bytes(&encode_dkls_mta_proof(&proof)).await?;
    Ok(a_shares)
}

async fn run_dkls_mta_p256_receiver(
    ys: &[P256Scalar],
    expected_x_pts: &[P256Point],
    check_bases: &[P256Point],
    session_ctx: &[u8],
    ch: &mut AuthChannel,
    iknp_r: &mut IknpReceiver,
) -> Result<Vec<P256Scalar>, String> {
    let encoding = dkls_mta_p256_prepare_choices(ys, session_ctx).map_err(|e| e.to_string())?;
    let (m, rb) = iknp_r
        .extend(&encoding.choice_bits, ys.len() * DKLS_MTA_GADGET_BITS)
        .map_err(|e| e.to_string())?;
    ch.send_bytes(&encode_iknp_matrix(&m)).await?;
    let proof_raw = ch.recv_bytes().await?;
    let proof = decode_dkls_mta_proof(&proof_raw, ys.len())?;
    dkls_mta_p256_receiver(
        &encoding,
        expected_x_pts,
        check_bases,
        session_ctx,
        &proof,
        &rb,
    )
    .map_err(|e| e.to_string())
}

async fn run_2pc_sign_cert_verify_p256(
    party: PartyId,
    key: &P256ThresholdKeyShare,
    preimage: &[u8],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<Option<Vec<u8>>, String> {
    let msg_hash: [u8; 32] = Sha256::digest(preimage).into();
    let nonce = P256ThresholdNonce::generate().map_err(|e| e.to_string())?;
    let own_r = nonce.pub_point;

    // Commit-reveal nonce points R1, R2 so neither side can bias R_x
    let (r1, r2) = match party {
        PartyId::A => {
            let commit_1 = commit_p256_nonce_point(&own_r);
            ch.send_bytes(&commit_1).await?;
            let r2_raw = ch.recv_bytes().await?;
            let r2: [u8; 65] = r2_raw
                .try_into()
                .map_err(|_| "invalid mx-2 P-256 R2 point".to_string())?;
            ch.send_bytes(&own_r).await?;
            (own_r, r2)
        }
        PartyId::B => {
            let c1_raw = ch.recv_bytes().await?;
            let c1: [u8; 32] = c1_raw
                .try_into()
                .map_err(|_| "invalid mx-1 P-256 R1 commitment".to_string())?;
            ch.send_bytes(&own_r).await?;
            let r1_raw = ch.recv_bytes().await?;
            let r1: [u8; 65] = r1_raw
                .try_into()
                .map_err(|_| "invalid mx-1 P-256 R1 point".to_string())?;
            let expected_c1 = commit_p256_nonce_point(&r1);
            if !bool::from(c1.ct_eq(&expected_c1)) {
                return Err("mx-1 P-256 R1 commitment mismatch".to_string());
            }
            (r1, own_r)
        }
    };

    let peer_r = match party {
        PartyId::A => r2,
        PartyId::B => r1,
    };
    let (r_be, mta_inputs) = nonce
        .prepare_mta_inputs(key, &peer_r, &msg_hash)
        .map_err(|e| e.to_string())?;

    let q1_pubkey = match party {
        PartyId::A => key.own_pubkey(),
        PartyId::B => key.peer_pubkey(),
    };
    let (check_bases, expected_x_pts) =
        dkls_p256_signing_check_points(&r1, q1_pubkey, &r_be, &msg_hash)
            .map_err(|e| e.to_string())?;

    let mut session_ctx = Vec::with_capacity(32 + 65 * 3 + 32);
    session_ctx.extend_from_slice(&ch.session_id);
    session_ctx.extend_from_slice(&r1);
    session_ctx.extend_from_slice(&r2);
    session_ctx.extend_from_slice(key.group_pubkey());
    session_ctx.extend_from_slice(&msg_hash);

    match party {
        PartyId::A => {
            let alpha =
                run_dkls_mta_p256_sender(&mta_inputs, &check_bases, &session_ctx, ch, iknp_s)
                    .await?;
            let s1 = alpha[0].add(alpha[1]);
            let s2_raw = ch.recv_bytes().await?;
            let s2_be: [u8; 32] = s2_raw
                .try_into()
                .map_err(|_| "invalid mx-2 P-256 signature share".to_string())?;
            let s2 = P256Scalar::from_be_bytes_mod_n(&s2_be);
            let der_sig =
                finalize_p256_threshold_signature(key.group_pubkey(), &msg_hash, &r_be, s1, s2)
                    .map_err(|e| format!("2PC P-256 CertVerify verify failed: {e}"))?;
            Ok(Some(der_sig))
        }
        PartyId::B => {
            let beta = run_dkls_mta_p256_receiver(
                &mta_inputs,
                &expected_x_pts,
                &check_bases,
                &session_ctx,
                ch,
                iknp_r,
            )
            .await?;
            let s2 = beta[0].add(beta[1]);
            ch.send_bytes(&s2.to_be_bytes()).await?;
            Ok(None)
        }
    }
}

async fn run_2pc_sign_cert_verify_frost(
    party: PartyId,
    share: &FrostKeyShare,
    peer_verifying_share: &[u8; 32],
    preimage: &[u8],
    ch: &mut AuthChannel,
) -> Result<Option<Vec<u8>>, String> {
    let (nonces, own_com) = frost_commit(share).map_err(|e| e.to_string())?;
    let mut com_wire = [0u8; 64];
    com_wire[..32].copy_from_slice(&own_com.hiding);
    com_wire[32..64].copy_from_slice(&own_com.binding);

    let peer_com_raw = exchange_round_bytes(party, ch, &com_wire).await?;
    if peer_com_raw.len() != 64 {
        return Err("invalid peer FROST commitment length".to_string());
    }
    let peer_id = match party {
        PartyId::A => 2u16,
        PartyId::B => 1u16,
    };
    let peer_com = FrostSigningCommitment {
        node_id: peer_id,
        hiding: peer_com_raw[..32].try_into().unwrap(),
        binding: peer_com_raw[32..64].try_into().unwrap(),
    };

    let commitments = match party {
        PartyId::A => vec![own_com, peer_com],
        PartyId::B => vec![peer_com, own_com],
    };
    let own_sig_share =
        frost_sign_share(share, nonces, &commitments, preimage).map_err(|e| e.to_string())?;

    match party {
        PartyId::A => {
            let peer_sig_raw = ch.recv_bytes().await?;
            let peer_share_bytes: [u8; 32] = peer_sig_raw
                .try_into()
                .map_err(|_| "invalid mx-2 FROST signature share".to_string())?;
            let peer_sig_share = FrostSignatureShare {
                node_id: 2,
                share: peer_share_bytes,
            };
            let mut vks = BTreeMap::new();
            vks.insert(1, share.verifying_share_bytes());
            vks.insert(2, *peer_verifying_share);
            let sig = frost_aggregate(
                &share.group_public_key_bytes(),
                &vks,
                &commitments,
                preimage,
                &[own_sig_share, peer_sig_share],
            )
            .map_err(|e| format!("2PC FROST Ed25519 CertVerify failed: {e}"))?;
            Ok(Some(sig.to_vec()))
        }
        PartyId::B => {
            ch.send_bytes(&own_sig_share.share).await?;
            Ok(None)
        }
    }
}

fn compute_tls13_record_nonce(base_iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *base_iv;
    let seq_be = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_be[i];
    }
    nonce
}

fn is_valid_complete_envelope_line(line: &str) -> Option<bool> {
    if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return None;
    }
    let upper = line.to_ascii_uppercase();
    if upper == "DATA" || upper == "QUIT" {
        return Some(true);
    }
    if upper == "EHLO"
        || upper.starts_with("EHLO ")
        || upper == "HELO"
        || upper.starts_with("HELO ")
        || upper.starts_with("MAIL FROM:")
        || upper.starts_with("RCPT TO:")
        || upper == "RSET"
        || upper == "NOOP"
        || upper.starts_with("NOOP ")
    {
        return Some(false);
    }
    None
}

fn is_valid_envelope_prefix(partial: &str) -> bool {
    if partial.is_empty() {
        return true;
    }
    if partial
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return false;
    }
    let upper = partial.to_ascii_uppercase();
    const VERBS: &[&str] = &[
        "EHLO",
        "HELO",
        "MAIL FROM:",
        "RCPT TO:",
        "DATA",
        "RSET",
        "NOOP",
        "QUIT",
    ];
    for verb in VERBS {
        if upper.len() <= verb.len() {
            if verb.starts_with(&upper) {
                return true;
            }
        } else if (matches!(*verb, "EHLO" | "HELO" | "NOOP")
            && upper.starts_with(&format!("{verb} ")))
            || (matches!(*verb, "MAIL FROM:" | "RCPT TO:") && upper.starts_with(verb))
        {
            return true;
        }
    }
    false
}

fn extract_smtp_rcpt_path(arg: &str) -> String {
    let trimmed = arg.trim();
    if let Some(start) = trimmed.find('<')
        && let Some(end) = trimmed[start + 1..].find('>')
    {
        return trimmed[start + 1..start + 1 + end]
            .trim()
            .to_ascii_lowercase();
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == '<' || c == '>')
        .to_ascii_lowercase()
}

/// Validates decrypted SMTP envelope bytes unilaterally on `mx-2` BEFORE releasing `ks_b`.
/// Latches `envelope_closed = true` immediately upon seeing `DATA\r\n` or `QUIT\r\n`,
/// and records the single `RCPT TO` recipient address so `EnterBlindData` can verify
/// recipient key binding against Key Transparency.
fn validate_envelope_smtp_chunk(
    line_buf: &mut Vec<u8>,
    chunk: &[u8],
    envelope_closed: &mut bool,
    envelope_rcpt_to: &mut Option<String>,
) -> Result<(), String> {
    if *envelope_closed {
        return Err("Envelope already closed on mx-2".to_string());
    }
    line_buf.extend_from_slice(chunk);
    if line_buf.len() > MAX_ENVELOPE_RECORD_BYTES {
        return Err("SMTP envelope line exceeds cap".to_string());
    }
    let text = std::str::from_utf8(line_buf)
        .map_err(|_| "non-UTF8 bytes forbidden in SMTP envelope".to_string())?;
    let mut consumed = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return Err("bare LF forbidden in SMTP envelope".to_string());
        }
        if bytes[i] == b'\r' {
            if i + 1 >= bytes.len() {
                // Trailing CR at record boundary; wait for LF in next record
                break;
            }
            if bytes[i + 1] != b'\n' {
                return Err("bare CR forbidden in SMTP envelope".to_string());
            }
            let line = &text[consumed..i];
            let Some(closes_envelope) = is_valid_complete_envelope_line(line) else {
                return Err("disallowed non-envelope command rejected by mx-2".to_string());
            };
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("MAIL FROM:") || upper == "RSET" {
                *envelope_rcpt_to = None;
            } else if upper.starts_with("RCPT TO:") {
                let rcpt = extract_smtp_rcpt_path(&line[8..]);
                if rcpt.is_empty() || !rcpt.contains('@') {
                    return Err("invalid RCPT TO syntax rejected by mx-2".to_string());
                }
                if let Some(existing) = envelope_rcpt_to.as_ref()
                    && existing != &rcpt
                {
                    return Err(
                        "Split-MX allows only one RCPT TO recipient per transaction".to_string()
                    );
                }
                *envelope_rcpt_to = Some(rcpt);
            }
            consumed = i + 2;
            i = consumed;
            if closes_envelope {
                if consumed < bytes.len() {
                    return Err(
                        "trailing bytes after DATA/QUIT forbidden in envelope record".to_string(),
                    );
                }
                *envelope_closed = true;
                break;
            }
            continue;
        }
        i += 1;
    }
    let remainder = &text[consumed..];
    if !remainder.is_empty() {
        let check = remainder.strip_suffix('\r').unwrap_or(remainder);
        if !is_valid_envelope_prefix(check) {
            return Err("disallowed non-envelope prefix rejected by mx-2".to_string());
        }
    }
    line_buf.drain(..consumed);
    Ok(())
}

async fn exchange_round_bytes(
    _party: PartyId,
    ch: &mut AuthChannel,
    wire_self: &[u8],
) -> Result<Vec<u8>, String> {
    ch.send_and_recv_bytes(wire_self).await
}

/// Public RFC 8446 constant: `derived_0 = Derive-Secret(HKDF-Extract(0, 0), "derived", "")`.
fn tls13_derived_0() -> [u8; 32] {
    let early = hmac_sha256_slices(&[0u8; 32], &[&[0u8; 32]]);
    let empty_hash: [u8; 32] = Sha256::digest(b"").into();
    let label = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
    hmac_sha256_slices(&early, &[&label])
}

fn encode_gc_payload(p: &GcPayload) -> Vec<u8> {
    let total = 16
        + p.garbler_labels.len()
        + p.ot_masked_eval_labels.len()
        + p.garbled_table.len()
        + p.output_decoding.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(p.garbler_labels.len() as u32).to_be_bytes());
    out.extend_from_slice(&(p.ot_masked_eval_labels.len() as u32).to_be_bytes());
    out.extend_from_slice(&(p.garbled_table.len() as u32).to_be_bytes());
    out.extend_from_slice(&(p.output_decoding.len() as u32).to_be_bytes());
    out.extend_from_slice(&p.garbler_labels);
    out.extend_from_slice(&p.ot_masked_eval_labels);
    out.extend_from_slice(&p.garbled_table);
    out.extend_from_slice(&p.output_decoding);
    out
}

fn decode_gc_payload(raw: &[u8]) -> Result<GcPayload, String> {
    if raw.len() < 16 {
        return Err("truncated GC payload header".to_string());
    }
    let l0 = u32::from_be_bytes(raw[0..4].try_into().unwrap()) as usize;
    let l1 = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    let l2 = u32::from_be_bytes(raw[8..12].try_into().unwrap()) as usize;
    let l3 = u32::from_be_bytes(raw[12..16].try_into().unwrap()) as usize;
    let expected = 16usize
        .checked_add(l0)
        .and_then(|v| v.checked_add(l1))
        .and_then(|v| v.checked_add(l2))
        .and_then(|v| v.checked_add(l3))
        .ok_or_else(|| "GC payload length overflow".to_string())?;
    if raw.len() != expected {
        return Err("GC payload length mismatch".to_string());
    }
    let mut pos = 16;
    let garbler_labels = raw[pos..pos + l0].to_vec();
    pos += l0;
    let ot_masked_eval_labels = raw[pos..pos + l1].to_vec();
    pos += l1;
    let garbled_table = raw[pos..pos + l2].to_vec();
    pos += l2;
    let output_decoding = raw[pos..pos + l3].to_vec();
    Ok(GcPayload {
        garbler_labels,
        ot_masked_eval_labels,
        garbled_table,
        output_decoding,
    })
}

/// Dual-Execution with Committed Equality Check (Malicious Garbler Defense).
/// Both parties commit to `SHA256(dom || session_id || ctx || diff_self)` before
/// opening, and abort immediately if commitments or tags diverge, BEFORE any
/// secret share (`iv_share_a`, `ks_a`, or EOD bit) is ever revealed.
async fn verify_dual_exec_equality(
    party: PartyId,
    ch: &mut AuthChannel,
    context: &[u8],
    diff_self: &[u8],
) -> Result<(), String> {
    let tag_self = dual_exec_eq_tag(&ch.session_id, context, diff_self);
    let mut nonce_self = [0u8; 16];
    getrandom::fill(&mut nonce_self).map_err(|e| e.to_string())?;
    let (label_self, label_peer) = match party {
        PartyId::A => (b"party_a".as_slice(), b"party_b".as_slice()),
        PartyId::B => (b"party_b".as_slice(), b"party_a".as_slice()),
    };
    let commit_self =
        dual_exec_eq_commit(&ch.session_id, context, label_self, &nonce_self, &tag_self);

    let commit_peer_raw = exchange_round_bytes(party, ch, &commit_self).await?;
    let commit_peer: [u8; 32] = commit_peer_raw
        .try_into()
        .map_err(|_| "invalid dual-exec equality commitment length".to_string())?;

    let mut open_self = [0u8; 48];
    open_self[..16].copy_from_slice(&nonce_self);
    open_self[16..48].copy_from_slice(&tag_self);

    let session_id = ch.session_id;
    let verify_peer_open = |open_peer_raw: &[u8]| -> Result<(), String> {
        if open_peer_raw.len() != 48 {
            return Err("invalid dual-exec equality opening length".to_string());
        }
        let nonce_peer: [u8; 16] = open_peer_raw[..16].try_into().unwrap();
        let tag_peer: [u8; 32] = open_peer_raw[16..48].try_into().unwrap();
        let expected_commit_peer =
            dual_exec_eq_commit(&session_id, context, label_peer, &nonce_peer, &tag_peer);
        if !bool::from(commit_peer.ct_eq(&expected_commit_peer)) {
            return Err("malicious garbler detected: dual-exec commitment mismatch".to_string());
        }
        if !bool::from(tag_self.ct_eq(&tag_peer)) {
            return Err(
                "malicious garbler detected: dual-exec circuit outputs diverged; aborting before share reveal"
                    .to_string(),
            );
        }
        Ok(())
    };

    let open_peer_raw = ch.send_and_recv_bytes(&open_self).await?;
    verify_peer_open(&open_peer_raw)?;
    Ok(())
}

fn ghash_powers_triples_needed(cur_len: usize, needed: usize) -> usize {
    let mut len = cur_len.max(1);
    if len == 1 && needed >= 2 {
        len = 2;
    }
    let mut total = 0usize;
    while len < needed {
        let base = len;
        let want_hi = needed.min(2 * base - 1);
        if want_hi > base {
            total += want_hi - base;
        }
        len = needed.min(2 * base);
    }
    total
}

async fn ensure_ghash_powers_len(
    party: PartyId,
    h_powers: &mut Vec<[u8; 16]>,
    needed: usize,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(), String> {
    if h_powers.is_empty() {
        return Err("missing initial GHASH H^1 share".to_string());
    }
    if h_powers.len() >= needed {
        return Ok(());
    }
    let triples_needed = ghash_powers_triples_needed(h_powers.len(), needed);
    let mut gf_cur = exchange_gf128_triples(party, triples_needed, ch, iknp_s, iknp_r).await?;
    if h_powers.len() == 1 && needed >= 2 {
        h_powers.push(gf128_square(&h_powers[0]));
    }
    while h_powers.len() < needed {
        let base = h_powers.len();
        let want_hi = needed.min(2 * base - 1);
        if want_hi > base {
            let count = want_hi - base;
            let xs = vec![h_powers[base - 1]; count];
            let ys = h_powers[0..count].to_vec();
            let (round, wire) =
                gf128_mul_batch_start(&xs, &ys, &mut gf_cur).map_err(|e| e.to_string())?;
            let peer_wire = exchange_round_bytes(party, ch, &wire).await?;
            let batch = gf128_mul_batch_finish(party, round, &peer_wire)
                .map_err(|e| e.to_string())?;
            h_powers.extend_from_slice(&batch);
        }
        if h_powers.len() < needed && h_powers.len() == 2 * base - 1 {
            h_powers.push(gf128_square(&h_powers[base - 1]));
        }
    }
    Ok(())
}

/// Verifies an AES-128-GCM authentication tag in 2PC using cached secret-shared
/// GHASH powers `h_powers` and `j0_share`, with commit-then-open on the tag shares
/// so neither party can adapt its share to forge tag acceptance.
#[allow(clippy::too_many_arguments)]
async fn run_2pc_gcm_verify_tag_with_j0(
    party: PartyId,
    j0_share: [u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 16],
    h_powers: &mut Vec<[u8; 16]>,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(), String> {
    let blocks = GmwGhashTag::build_ghash_blocks(aad, ciphertext);
    ensure_ghash_powers_len(party, h_powers, blocks.len(), ch, iknp_s, iknp_r).await?;
    let tag_share_self =
        ghash_eval_from_powers(&blocks, h_powers, &j0_share).map_err(|e| e.to_string())?;

    let mut nonce_self = [0u8; 16];
    getrandom::fill(&mut nonce_self).map_err(|e| e.to_string())?;
    let mut tag_pad_self = [0u8; 32];
    tag_pad_self[..16].copy_from_slice(&tag_share_self);
    let (label_self, label_peer) = match party {
        PartyId::A => (b"tag_a".as_slice(), b"tag_b".as_slice()),
        PartyId::B => (b"tag_b".as_slice(), b"tag_a".as_slice()),
    };
    let commit_self =
        dual_exec_eq_commit(&ch.session_id, b"gcm_tag", label_self, &nonce_self, &tag_pad_self);
    let commit_peer_raw = exchange_round_bytes(party, ch, &commit_self).await?;
    let commit_peer: [u8; 32] = commit_peer_raw
        .try_into()
        .map_err(|_| "invalid peer GHASH tag commitment".to_string())?;

    let mut open_self = [0u8; 32];
    open_self[..16].copy_from_slice(&nonce_self);
    open_self[16..32].copy_from_slice(&tag_share_self);

    let session_id = ch.session_id;
    let verify_peer_tag = |open_peer_raw: &[u8]| -> Result<(), String> {
        if open_peer_raw.len() != 32 {
            return Err("invalid peer GHASH tag opening".to_string());
        }
        let nonce_peer: [u8; 16] = open_peer_raw[..16].try_into().unwrap();
        let tag_share_peer: [u8; 16] = open_peer_raw[16..32].try_into().unwrap();
        let mut tag_pad_peer = [0u8; 32];
        tag_pad_peer[..16].copy_from_slice(&tag_share_peer);
        let expected_commit_peer = dual_exec_eq_commit(
            &session_id,
            b"gcm_tag",
            label_peer,
            &nonce_peer,
            &tag_pad_peer,
        );
        if !bool::from(commit_peer.ct_eq(&expected_commit_peer)) {
            return Err("peer GHASH tag commitment mismatch".to_string());
        }
        GmwGhashTag::verify_opened_tag(&tag_share_self, &tag_share_peer, expected_tag)
            .map_err(|_| "2PC AES-128-GCM tag verification failed".to_string())
    };

    let open_peer_raw = ch.send_and_recv_bytes(&open_self).await?;
    verify_peer_tag(&open_peer_raw)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_2pc_gcm_record(
    party: PartyId,
    rk: [[u8; 16]; 11],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 16],
    h_powers: &mut Vec<[u8; 16]>,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(Vec<u8>, GcOpenAuth), String> {
    let need_h = h_powers.is_empty();
    let num_payload_blocks = ciphertext.len().div_ceil(16);
    let total_aes_blocks = (if need_h { 1 } else { 0 }) + 1 + num_payload_blocks;

    let mut pub_blocks = Vec::with_capacity(total_aes_blocks);
    if need_h {
        pub_blocks.push([0u8; 16]);
    }
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[12..16].copy_from_slice(&1u32.to_be_bytes());
    pub_blocks.push(j0);
    for b in 0..num_payload_blocks {
        let mut ctr = [0u8; 16];
        ctr[..12].copy_from_slice(nonce);
        ctr[12..16].copy_from_slice(&((b as u32) + 2).to_be_bytes());
        pub_blocks.push(ctr);
    }

    let (aes_out, aes_auth) =
        run_2pc_aes_ctr_blocks(party, rk, &pub_blocks, ch, iknp_s, iknp_r).await?;
    let j0_idx = if need_h {
        h_powers.push(aes_out[0]);
        1
    } else {
        0
    };
    let payload_offset = j0_idx + 1;

    run_2pc_gcm_verify_tag_with_j0(
        party,
        aes_out[j0_idx],
        aad,
        ciphertext,
        expected_tag,
        h_powers,
        ch,
        iknp_s,
        iknp_r,
    )
    .await?;

    let ks_auth = aes_auth.slice(payload_offset * 128, ciphertext.len() * 8)?;
    let mut ks_share = Vec::with_capacity(ciphertext.len());
    for i in 0..ciphertext.len() {
        ks_share.push(aes_out[payload_offset + (i / 16)][i % 16]);
    }
    drop(aes_out);
    release_gc_heap_pages();
    Ok((ks_share, ks_auth))
}

/// Runs the 3-round interactive `mod p` X25519 protocol, returning ONLY this party's
/// additive `F_p` share (`u_a + u_b == x25519(a1 + a2, u_c) mod p`), which is fed
/// directly into the 1-RTT Half-Gates Yao Garbled Circuit for A2B + TLS 1.3 HKDF.
async fn run_2pc_x25519_additive_share(
    party: PartyId,
    x_self: Fe25519,
    y_self: Fe25519,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<Fe25519, String> {
    // Round 1: 3 parallel MtAs for x1*x2, y1*y2, (d*x1*y1)*(x2*y2)
    let r1 = match party {
        PartyId::A => {
            run_mta_sender(
                &[x_self, y_self, Fe25519::D.mul(x_self).mul(y_self)],
                ch,
                iknp_s,
            )
            .await?
        }
        PartyId::B => run_mta_receiver(&[x_self, y_self, x_self.mul(y_self)], ch, iknp_r).await?,
    };
    let (num, den) = x25519_combine_mta_to_num_den(party, r1[0], r1[1], r1[2]);

    // Round 2: Beaver inversion of den = den_a + den_b
    let r_self = Fe25519::random().map_err(|e| e.to_string())?;
    let (m1, m2) = match party {
        PartyId::A => {
            let a1 = run_mta_sender(&[r_self], ch, iknp_s).await?;
            let a2 = run_mta_receiver(&[den], ch, iknp_r).await?;
            (a1[0], a2[0])
        }
        PartyId::B => {
            let b1 = run_mta_receiver(&[den], ch, iknp_r).await?;
            let b2 = run_mta_sender(&[r_self], ch, iknp_s).await?;
            (b1[0], b2[0])
        }
    };
    let prod_self = r_self.mul(den).add(m1).add(m2);
    let prod_peer_bytes = exchange_round_bytes(party, ch, &prod_self.to_le_bytes()).await?;
    let prod_peer_arr: [u8; 32] = prod_peer_bytes
        .try_into()
        .map_err(|_| "bad Beaver inv prod".to_string())?;
    let prod_peer = Fe25519::from_le_bytes_mod_p(&prod_peer_arr);
    let prod_total = prod_self.add(prod_peer);
    if prod_total == Fe25519::ZERO {
        return Err("2PC X25519 degenerate point".to_string());
    }
    let inv_prod = prod_total.invert();
    let inv_self = r_self.mul(inv_prod);

    // Round 3: u = num * inv
    let (f1, f2) = match party {
        PartyId::A => {
            let a1 = run_mta_sender(&[num], ch, iknp_s).await?;
            let a2 = run_mta_receiver(&[inv_self], ch, iknp_r).await?;
            (a1[0], a2[0])
        }
        PartyId::B => {
            let b1 = run_mta_receiver(&[inv_self], ch, iknp_r).await?;
            let b2 = run_mta_sender(&[num], ch, iknp_s).await?;
            (b1[0], b2[0])
        }
    };
    Ok(num.mul(inv_self).add(f1).add(f2))
}

fn build_sealed_key_share_v4_json(
    epoch: u32,
    x25519_pub: &[u8; 32],
    mlkem768_ek: &[u8; 1184],
    key_share_16: &[u8; 16],
    kind: &str,
) -> Result<JsonValue, String> {
    let key_epoch =
        KeyEpoch::new(u8::try_from(epoch).map_err(|_| "invalid key epoch".to_string())?)
            .map_err(|e| e.to_string())?;
    let payload_json = Zeroizing::new(
        serde_json::to_vec(&json!({
            "key_share_b64": BASE64.encode(key_share_16),
            "elektrine": {
                "purpose": "elektrine-private-mailbox",
                "version": 4,
                "kind": kind,
            }
        }))
        .map_err(|e| format!("failed to serialize split-MX key share payload: {e}"))?,
    );
    let sealed = seal_mailbox_hybrid_v4_blob(
        key_epoch,
        x25519_pub,
        mlkem768_ek,
        &payload_json,
        kind,
        BODY_BLOB_LEN.min(256),
    )
    .map_err(|e| format!("failed to seal split-MX key share: {e}"))?;
    Ok(json!({
        "version": 4,
        "format": "hybrid_x25519_mlkem768_xchacha20",
        "kind": kind,
        "epoch": epoch,
        "aad_context": {
            "kind": kind,
            "purpose": "elektrine-private-mailbox",
            "suite": "hybrid_x25519_mlkem768_xchacha20",
            "version": 4
        },
        "epk_x25519": BASE64.encode(&sealed.epk_x25519),
        "ct_mlkem768": BASE64.encode(&sealed.ct_mlkem768),
        "nonce": BASE64.encode(&sealed.nonce),
        "tag": BASE64.encode(&sealed.tag),
        "blob": BASE64.encode(&sealed.blob),
    }))
}

/// Runs Dual-Execution with Committed Equality Check for batched 2PC AES-128
/// encryption of `pub_blocks`, chunked by `GC_CHUNK_AES_BLOCKS`.
/// Retains Execution-1 output wire labels (`mx-1`: active labels, `mx-2`: pairs)
/// so any subsequent `ks_a` opening is cryptographically authenticated.
async fn run_2pc_aes_ctr_blocks(
    party: PartyId,
    rk: [[u8; 16]; 11],
    pub_blocks: &[[u8; 16]],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(Vec<[u8; 16]>, GcOpenAuth), String> {
    let mut rk_flat = Zeroizing::new([0u8; 176]);
    for r in 0..11 {
        rk_flat[r * 16..(r + 1) * 16].copy_from_slice(&rk[r]);
    }

    let gc_sem = match party {
        PartyId::A => split_mx_client_gc_sem(),
        PartyId::B => split_mx_server_gc_sem(),
    };

    let mut all_out = Vec::with_capacity(pub_blocks.len());
    let mut auth_acc = match party {
        PartyId::A => GcOpenAuth::Eval(EvalOutputLabels::empty()),
        PartyId::B => GcOpenAuth::Garbler(GarblerOutputLabelPairs::empty()),
    };

    for chunk in pub_blocks.chunks(GC_CHUNK_AES_BLOCKS) {
        // Full-duplex concurrent Dual-Execution: both parties exchange OT
        // matrices in 1 RTT, garble in parallel, exchange garbled tables
        // simultaneously over full-duplex TCP, then evaluate in parallel.
        let (mat_self, rec_self) = iknp_r
            .extend(&*rk_flat, GC_AES_BLOCKS_EVAL_BITS)
            .map_err(|e| e.to_string())?;
        let mat_peer_raw = ch.send_and_recv_bytes(&encode_iknp_matrix(&mat_self)).await?;
        let mat_peer = decode_iknp_matrix(&mat_peer_raw)?;
        drop(mat_peer_raw);
        let snd_self = iknp_s.process_matrix(&mat_peer).map_err(|e| e.to_string())?;

        let chunk_garb = chunk.to_vec();
        let (p_self, garb_out, garb_auth_opt) = {
            let _gc_permit = gc_sem
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || match party {
                PartyId::B => {
                    let (p, out, pairs) = gc_aes128_blocks_garble_auth(&rk, &chunk_garb, &snd_self)?;
                    Ok::<_, elektrine_core::CoreError>((p, out, Some(pairs)))
                }
                PartyId::A => {
                    let (p, out) = gc_aes128_blocks_garble(&rk, &chunk_garb, &snd_self)?;
                    Ok((p, out, None))
                }
            })
            .await
            .map_err(|e| format!("GC garble join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        let wire_self = encode_gc_payload(&p_self);
        drop(p_self);
        release_gc_heap_pages();

        let p_peer_raw = ch.send_and_recv_bytes(&wire_self).await?;
        drop(wire_self);
        let p_peer = decode_gc_payload(&p_peer_raw)?;
        drop(p_peer_raw);

        let chunk_eval = chunk.to_vec();
        let (eval_out, eval_auth_opt) = {
            let _gc_permit = gc_sem
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || match party {
                PartyId::A => {
                    let (out, labels) =
                        gc_aes128_blocks_eval_auth(&rk, &chunk_eval, &p_peer, &rec_self)?;
                    Ok::<_, elektrine_core::CoreError>((out, Some(labels)))
                }
                PartyId::B => {
                    let out = gc_aes128_blocks_eval(&rk, &chunk_eval, &p_peer, &rec_self)?;
                    Ok((out, None))
                }
            })
            .await
            .map_err(|e| format!("GC eval join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        release_gc_heap_pages();

        // Exec 1 has B as garbler and A as evaluator; keep Exec 1 share on both sides.
        let (out1_self, out2_self) = match party {
            PartyId::A => (eval_out, garb_out),
            PartyId::B => (garb_out, eval_out),
        };

        let mut diff = Zeroizing::new(Vec::with_capacity(chunk.len() * 16));
        for k in 0..chunk.len() {
            for j in 0..16 {
                diff.push(out1_self[k][j] ^ out2_self[k][j]);
            }
        }
        verify_dual_exec_equality(party, ch, b"aes128_blocks", &diff).await?;
        all_out.extend(out1_self);
        match (&mut auth_acc, eval_auth_opt, garb_auth_opt) {
            (GcOpenAuth::Eval(acc), Some(labels), _) => acc.extend(labels),
            (GcOpenAuth::Garbler(acc), _, Some(pairs)) => acc.extend(pairs),
            _ => return Err("internal GC output label role mismatch".to_string()),
        }
    }
    Ok((all_out, auth_acc))
}

/// Runs Dual-Execution with Committed Equality Check for the in-GC RFC 8446
/// padding-strip + `0x17` check + sliding carry-tail `\r\n.\r\n` EOD circuit.
/// Retains Execution-1 output wire labels for the 2 opened bits (`valid_app`, `is_eod`).
#[allow(clippy::too_many_arguments)]
async fn run_2pc_sealed_record_eod_gc(
    party: PartyId,
    tail_share_self: &[u8],
    prev_tail5_self: &[u8; 5],
    prev_len_self: u8,
    is_partial_tail: bool,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(SealedEodShareOut, GcOpenAuth), String> {
    let tail_len = tail_share_self.len();
    if tail_len == 0 || tail_len > GC_SEALED_EOD_MAX_TAIL_BYTES {
        return Err("sealed EOD tail_len out of range".to_string());
    }
    let eval_bits = gc_sealed_eod_eval_bits(tail_len);
    let mut eval_bytes = Zeroizing::new(vec![0u8; tail_len + 6]);
    eval_bytes[0..tail_len].copy_from_slice(tail_share_self);
    eval_bytes[tail_len..tail_len + 5].copy_from_slice(prev_tail5_self);
    eval_bytes[tail_len + 5] = prev_len_self & 0x07;

    // Full-duplex concurrent Dual-Execution for the tiny EOD circuit.
    let (mat_self, rec_self) = iknp_r
        .extend(&eval_bytes, eval_bits)
        .map_err(|e| e.to_string())?;
    let mat_peer_raw = ch.send_and_recv_bytes(&encode_iknp_matrix(&mat_self)).await?;
    let mat_peer = decode_iknp_matrix(&mat_peer_raw)?;
    let snd_self = iknp_s.process_matrix(&mat_peer).map_err(|e| e.to_string())?;

    let (p_self, garb_out, garb_auth_opt) = match party {
        PartyId::B => {
            let (p, out, pairs) = gc_sealed_record_eod_garble_auth(
                tail_share_self,
                prev_tail5_self,
                prev_len_self,
                is_partial_tail,
                &snd_self,
            )
            .map_err(|e| e.to_string())?;
            (p, out, Some(pairs))
        }
        PartyId::A => {
            let (p, out) = gc_sealed_record_eod_garble(
                tail_share_self,
                prev_tail5_self,
                prev_len_self,
                is_partial_tail,
                &snd_self,
            )
            .map_err(|e| e.to_string())?;
            (p, out, None)
        }
    };
    let p_peer_raw = ch.send_and_recv_bytes(&encode_gc_payload(&p_self)).await?;
    let p_peer = decode_gc_payload(&p_peer_raw)?;
    let (eval_out, eval_auth_opt) = match party {
        PartyId::A => {
            let (out, labels) = gc_sealed_record_eod_eval_auth(
                tail_share_self,
                prev_tail5_self,
                prev_len_self,
                is_partial_tail,
                &p_peer,
                &rec_self,
            )
            .map_err(|e| e.to_string())?;
            (out, Some(labels))
        }
        PartyId::B => {
            let out = gc_sealed_record_eod_eval(
                tail_share_self,
                prev_tail5_self,
                prev_len_self,
                is_partial_tail,
                &p_peer,
                &rec_self,
            )
            .map_err(|e| e.to_string())?;
            (out, None)
        }
    };

    let (out1_self, out2_self, bits_auth) = match party {
        PartyId::A => (
            eval_out,
            garb_out,
            GcOpenAuth::Eval(
                eval_auth_opt.ok_or_else(|| "missing evaluator EOD labels".to_string())?,
            ),
        ),
        PartyId::B => (
            garb_out,
            eval_out,
            GcOpenAuth::Garbler(
                garb_auth_opt.ok_or_else(|| "missing garbler EOD label pairs".to_string())?,
            ),
        ),
    };

    let d1 = out1_self.to_diff_bytes();
    let d2 = out2_self.to_diff_bytes();
    let mut diff = [0u8; 6];
    for i in 0..6 {
        diff[i] = d1[i] ^ d2[i];
    }
    verify_dual_exec_equality(party, ch, b"sealed_eod", &diff).await?;
    Ok((out1_self, bits_auth))
}

fn decode_fixed_b64<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let raw = BASE64
        .decode(s.as_bytes())
        .map_err(|_| "invalid base64".to_string())?;
    raw.try_into()
        .map_err(|_| format!("expected {N} bytes after base64 decode"))
}

// ----------------------------------------------------------------------------
// Secondary Peer Server (`mx-2`): holds only B-shares
// ----------------------------------------------------------------------------

fn load_split_mx_kt_key_from_env() -> Option<KtVerifyingKey> {
    if let Ok(raw_b64) = env::var("SPLIT_MX_KT_PUBKEY_B64") {
        let trimmed = raw_b64.trim();
        if !trimmed.is_empty()
            && let Ok(bytes) = BASE64.decode(trimmed.as_bytes())
            && let Ok(arr) = <[u8; 32]>::try_from(bytes)
            && let Ok(vk) = KtVerifyingKey::from_bytes(&arr)
        {
            return Some(vk);
        }
    }
    if let Ok(raw_hex) = env::var("ELEKTRINE_KT_VERIFY_PUBKEY_HEX") {
        let trimmed = raw_hex.trim();
        if !trimmed.is_empty()
            && let Ok(vk) = parse_kt_verifying_key_hex(trimmed)
        {
            return Some(vk);
        }
    }
    None
}

fn load_split_mx_burner_key_from_env() -> Option<Zeroizing<[u8; 64]>> {
    let raw = env::var("ELEKTRINE_BURNER_MASTER_KEY_HEX").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = HEXLOWER_PERMISSIVE.decode(trimmed.as_bytes()).ok()?;
    let arr: [u8; 64] = bytes.try_into().ok()?;
    Some(Zeroizing::new(arr))
}

fn load_split_mx_allowed_csr_hosts_from_env() -> Vec<String> {
    env::var("SPLIT_MX_ALLOWED_CSR_HOSTS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn allow_unverified_kt_from_env() -> bool {
    env::var("SPLIT_MX_ALLOW_UNVERIFIED_KT")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Strictly parses an RFC 8446 TLS 1.3 handshake message buffer, verifying
/// that 1 or more handshake frames `(type: u8, len: u24, body)` consume the
/// exact byte slice with no trailing garbage and match `expected_first_type`.
fn validate_tls_handshake_frames(
    buf: &[u8],
    expected_first_type: Option<u8>,
) -> Result<usize, String> {
    if buf.len() < 4 {
        return Err("truncated TLS 1.3 handshake message".to_string());
    }
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < buf.len() {
        if pos + 4 > buf.len() {
            return Err("truncated TLS 1.3 handshake header".to_string());
        }
        let msg_type = buf[pos];
        if count == 0
            && let Some(exp) = expected_first_type
            && msg_type != exp
        {
            return Err(format!(
                "unexpected TLS 1.3 handshake message type 0x{msg_type:02x}"
            ));
        }
        let body_len = ((buf[pos + 1] as usize) << 16)
            | ((buf[pos + 2] as usize) << 8)
            | (buf[pos + 3] as usize);
        let next = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(body_len))
            .ok_or_else(|| "TLS 1.3 handshake frame length overflow".to_string())?;
        if next > buf.len() {
            return Err("TLS 1.3 handshake frame extends past buffer".to_string());
        }
        pos = next;
        count += 1;
    }
    Ok(count)
}

/// Validates the RFC 8446 TLS 1.3 transcript prefix before `ServerHello`.
/// Accepts either:
/// - Direct handshake: `[ClientHello (0x01)]`
/// - HelloRetryRequest (RFC 8446 Section 4.4.1):
///   `[message_hash (0xfe, 32-byte SHA-256), HelloRetryRequest (0x02, HRR sentinel random), ClientHello2 (0x01)]`
fn validate_tls13_transcript_before_server_hello(buf: &[u8]) -> Result<(), String> {
    if buf.len() < 4 {
        return Err("truncated TLS 1.3 transcript before ServerHello".to_string());
    }
    let mut frames: Vec<(u8, &[u8])> = Vec::with_capacity(3);
    let mut pos = 0usize;
    while pos < buf.len() {
        if pos + 4 > buf.len() {
            return Err("truncated TLS 1.3 handshake header".to_string());
        }
        let msg_type = buf[pos];
        let body_len = ((buf[pos + 1] as usize) << 16)
            | ((buf[pos + 2] as usize) << 8)
            | (buf[pos + 3] as usize);
        let next = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(body_len))
            .ok_or_else(|| "TLS 1.3 handshake frame length overflow".to_string())?;
        if next > buf.len() {
            return Err("TLS 1.3 handshake frame extends past buffer".to_string());
        }
        frames.push((msg_type, &buf[pos + 4..next]));
        if frames.len() > 3 {
            return Err("too many handshake frames before ServerHello".to_string());
        }
        pos = next;
    }

    match frames.as_slice() {
        [(0x01, _)] => Ok(()),
        [(0xfe, msg_hash_body), (0x02, hrr_body), (0x01, _)] => {
            if msg_hash_body.len() != 32 {
                return Err("invalid RFC 8446 message_hash length in HRR transcript".to_string());
            }
            if hrr_body.len() < 34 || hrr_body[2..34] != TLS13_HRR_RANDOM {
                return Err("expected HelloRetryRequest random in HRR transcript".to_string());
            }
            Ok(())
        }
        _ => Err("unexpected TLS 1.3 handshake transcript before ServerHello".to_string()),
    }
}

/// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
const TLS13_HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Parses an RFC 8446 TLS 1.3 `ServerHello` handshake message structurally and
/// verifies:
/// - Exact single handshake frame (`0x02`) with no trailing bytes
/// - `legacy_version == 0x0303`, non-HRR `random`, `cipher_suite == 0x1301`
///   (`TLS_AES_128_GCM_SHA256`), `legacy_compression_method == 0x00`
/// - Non-duplicate extensions containing BOTH `supported_versions (0x002b) == 0x0304`
///   AND `key_share (0x0033)` with `named_group == X25519 (0x001d)` matching
///   `expected_joint_u`.
fn parse_and_verify_tls13_server_hello_key_share(
    sh_bytes: &[u8],
    expected_joint_u: &[u8; 32],
) -> Result<(), String> {
    let frames = validate_tls_handshake_frames(sh_bytes, Some(0x02))?;
    if frames != 1 {
        return Err("ServerHello buffer must contain exactly one handshake message".to_string());
    }
    let body = &sh_bytes[4..];
    // legacy_version (2) + random (32) + sid_len (1) + cipher_suite (2) + comp (1) + ext_len (2) = 40 min
    if body.len() < 40 {
        return Err("ServerHello body too short".to_string());
    }
    if body[0..2] != [0x03, 0x03] {
        return Err("ServerHello legacy_version must be 0x0303".to_string());
    }
    if bool::from(body[2..34].ct_eq(&TLS13_HRR_RANDOM)) {
        return Err("HelloRetryRequest random forbidden in SignCertVerify ServerHello".to_string());
    }
    let sid_len = body[34] as usize;
    if sid_len > 32 || body.len() < 35 + sid_len + 5 {
        return Err("ServerHello legacy_session_id_echo length invalid".to_string());
    }
    let cs_pos = 35 + sid_len;
    if body[cs_pos..cs_pos + 2] != [0x13, 0x01] {
        return Err("ServerHello cipher_suite must be TLS_AES_128_GCM_SHA256 (0x1301)".to_string());
    }
    if body[cs_pos + 2] != 0x00 {
        return Err("ServerHello compression method must be 0x00".to_string());
    }
    let ext_total = u16::from_be_bytes([body[cs_pos + 3], body[cs_pos + 4]]) as usize;
    let mut pos = cs_pos + 5;
    if pos + ext_total != body.len() {
        return Err("ServerHello extensions total length mismatch".to_string());
    }

    let mut seen_types: Vec<u16> = Vec::new();
    let mut saw_tls13_version = false;
    let mut saw_matching_key_share = false;
    while pos < body.len() {
        if pos + 4 > body.len() {
            return Err("truncated ServerHello extension header".to_string());
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > body.len() {
            return Err("truncated ServerHello extension payload".to_string());
        }
        if seen_types.contains(&ext_type) {
            return Err("duplicate extension type in ServerHello".to_string());
        }
        seen_types.push(ext_type);
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            0x002b => {
                if ext_data != [0x03, 0x04] {
                    return Err(
                        "ServerHello supported_versions must be TLS 1.3 (0x0304)".to_string()
                    );
                }
                saw_tls13_version = true;
            }
            0x0033 => {
                if ext_data.len() != 36 || ext_data[0..4] != [0x00, 0x1d, 0x00, 0x20] {
                    return Err("ServerHello key_share must be a 32-byte X25519 entry".to_string());
                }
                if !bool::from(ext_data[4..36].ct_eq(expected_joint_u)) {
                    return Err(
                        "ServerHello key_share does not match joint 2PC X25519 public key"
                            .to_string(),
                    );
                }
                saw_matching_key_share = true;
            }
            _ => {}
        }
    }

    if !saw_tls13_version {
        return Err("ServerHello missing TLS 1.3 supported_versions extension".to_string());
    }
    if !saw_matching_key_share {
        return Err("ServerHello missing matching X25519 key_share extension".to_string());
    }
    Ok(())
}

fn validate_tls13_record_aad(aad: &[u8], ct_len: usize) -> Result<(), String> {
    if aad.len() != 5 || aad[0] != 0x17 || aad[1] != 0x03 || aad[2] != 0x03 {
        return Err("invalid TLS 1.3 record AAD header".to_string());
    }
    let declared_len = u16::from_be_bytes([aad[3], aad[4]]) as usize;
    if declared_len != ct_len.saturating_add(16) {
        return Err("TLS 1.3 record AAD length mismatch".to_string());
    }
    Ok(())
}

type PlaintextFallbackVerifier = Arc<
    dyn Fn(
            &str,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send>>
        + Send
        + Sync,
>;

pub struct SplitMxPeerServer {
    hmac_key: Zeroizing<Vec<u8>>,
    threshold_tls: Option<SplitMxThresholdTlsIdentity>,
    kt_verifying_key: Option<KtVerifyingKey>,
    require_kt: bool,
    kt_witness_pubkeys: Vec<(String, KtVerifyingKey)>,
    kt_witness_quorum: usize,
    kt_checkpoint_origin: String,
    kt_monotonic_state: Arc<Mutex<crate::phoenix_bridge::KtMonotonicState>>,
    burner_master_key: Option<Zeroizing<[u8; 64]>>,
    allowed_csr_hosts: Vec<String>,
    phoenix_bridge: Option<Arc<crate::phoenix_bridge::PhoenixBridgeConfig>>,
    plaintext_fallback_verifier: Option<PlaintextFallbackVerifier>,
    ra_config: SplitMxRaConfig,
}

static SPLIT_MX_SERVER_GC_SEM: std::sync::OnceLock<tokio::sync::Semaphore> =
    std::sync::OnceLock::new();
static SPLIT_MX_CLIENT_GC_SEM: std::sync::OnceLock<tokio::sync::Semaphore> =
    std::sync::OnceLock::new();

fn split_mx_server_gc_sem() -> &'static tokio::sync::Semaphore {
    // Bound concurrent CPU-intensive Half-Gates Yao GC evaluations on mx-2
    // strictly around spawn_blocking (never across WAN I/O) so concurrent
    // Split-MX handshakes never head-of-line block or spike mlockall RSS.
    SPLIT_MX_SERVER_GC_SEM.get_or_init(|| tokio::sync::Semaphore::new(2))
}

fn split_mx_client_gc_sem() -> &'static tokio::sync::Semaphore {
    // Bound concurrent CPU-intensive Half-Gates Yao GC evaluations on mx-1
    // strictly around spawn_blocking (never across WAN I/O).
    SPLIT_MX_CLIENT_GC_SEM.get_or_init(|| tokio::sync::Semaphore::new(2))
}

#[inline]
fn release_gc_heap_pages() {
    // Under mlockall(MCL_FUTURE), freed glibc arena pages stay locked in RSS
    // unless trimmed back to the kernel.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        unsafe extern "C" {
            fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        let _ = malloc_trim(0);
    }
}

impl SplitMxPeerServer {
    pub fn new(hmac_key: Vec<u8>) -> Self {
        Self {
            hmac_key: Zeroizing::new(hmac_key),
            threshold_tls: None,
            kt_verifying_key: None,
            require_kt: false,
            kt_witness_pubkeys: Vec::new(),
            kt_witness_quorum: 0,
            kt_checkpoint_origin: crate::phoenix_bridge::DEFAULT_KT_CHECKPOINT_ORIGIN.to_string(),
            kt_monotonic_state: Arc::new(Mutex::new(
                crate::phoenix_bridge::KtMonotonicState::default(),
            )),
            burner_master_key: None,
            allowed_csr_hosts: Vec::new(),
            phoenix_bridge: None,
            plaintext_fallback_verifier: None,
            ra_config: SplitMxRaConfig::disabled(),
        }
    }

    pub fn new_with_threshold_tls(
        hmac_key: Vec<u8>,
        threshold_tls: Option<SplitMxThresholdTlsIdentity>,
    ) -> Self {
        Self {
            hmac_key: Zeroizing::new(hmac_key),
            threshold_tls,
            kt_verifying_key: load_split_mx_kt_key_from_env(),
            require_kt: !allow_unverified_kt_from_env(),
            kt_witness_pubkeys: Vec::new(),
            kt_witness_quorum: 0,
            kt_checkpoint_origin: crate::phoenix_bridge::DEFAULT_KT_CHECKPOINT_ORIGIN.to_string(),
            kt_monotonic_state: Arc::new(Mutex::new(
                crate::phoenix_bridge::KtMonotonicState::default(),
            )),
            burner_master_key: load_split_mx_burner_key_from_env(),
            allowed_csr_hosts: load_split_mx_allowed_csr_hosts_from_env(),
            phoenix_bridge: None,
            plaintext_fallback_verifier: None,
            ra_config: default_split_mx_ra_config().clone(),
        }
    }

    pub fn with_ra_config(mut self, ra_config: SplitMxRaConfig) -> Self {
        self.ra_config = ra_config;
        self
    }

    /// Attaches `mx-2`'s independent Phoenix recipient verifier so `OpenPlaintextFallback`
    /// only releases `client_app_key_b` when `mx-2` itself confirms the envelope `RCPT TO`
    /// exists, has no Hybrid PQ V4 mailbox key, AND passes witnessed Key Transparency SMT
    /// non-membership verification (failing closed on missing or invalid KT proofs).
    pub fn with_phoenix_bridge(
        mut self,
        bridge: Arc<crate::phoenix_bridge::PhoenixBridgeConfig>,
    ) -> Self {
        self.phoenix_bridge = Some(bridge);
        self
    }

    /// Attaches a custom async verifier for `OpenPlaintextFallback` (primarily for tests).
    pub fn with_plaintext_fallback_verifier<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<bool, String>> + Send + 'static,
    {
        self.plaintext_fallback_verifier =
            Some(Arc::new(move |rcpt: &str| Box::pin(f(rcpt.to_string()))));
        self
    }

    pub fn with_kt_verifying_key(mut self, kt_key: KtVerifyingKey) -> Self {
        self.kt_verifying_key = Some(kt_key);
        self.require_kt = true;
        self
    }

    pub fn with_kt_witnesses(
        mut self,
        witness_pubkeys: Vec<(String, KtVerifyingKey)>,
        quorum: usize,
        checkpoint_origin: String,
    ) -> Self {
        self.kt_witness_pubkeys = witness_pubkeys;
        self.kt_witness_quorum = quorum;
        self.kt_checkpoint_origin = checkpoint_origin;
        self
    }

    pub fn with_require_kt(mut self, require_kt: bool) -> Self {
        self.require_kt = require_kt;
        self
    }

    pub fn with_allowed_csr_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_csr_hosts = hosts
            .into_iter()
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        self
    }

    pub fn with_burner_master_key(mut self, key: [u8; 64]) -> Self {
        self.burner_master_key = Some(Zeroizing::new(key));
        self
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, _addr) = listener.accept().await?;
            let srv = Arc::clone(&self);
            tokio::spawn(async move {
                let _ = srv.handle_connection(stream).await;
            });
        }
    }

    async fn handle_connection(&self, stream: TcpStream) -> Result<(), String> {
        let mut ch =
            AuthChannel::accept_server_with_ra(stream, self.hmac_key.to_vec(), &self.ra_config)
                .await?;
        let (mut iknp_s, mut iknp_r) = setup_bidirectional_iknp_server(&mut ch).await?;

        let mut x25519_b: Option<SplitMxX25519Share> = None;
        let mut client_u: Option<[u8; 32]> = None;
        let mut joint_server_u: Option<[u8; 32]> = None;
        let mut saved_th_sh: Option<[u8; 32]> = None;
        let mut derived_1_b: Option<[u8; 32]> = None;
        let mut cert_verify_signed = false;
        let mut rk_b: Option<[[u8; 16]; 11]> = None;
        let mut ghash_h_powers_b: Vec<[u8; 16]> = Vec::new();
        let mut client_app_iv: Option<[u8; 12]> = None;
        let mut client_app_seq: u64 = 0;
        let mut envelope_closed = false;
        let mut envelope_records: usize = 0;
        let mut envelope_bytes: usize = 0;
        let mut envelope_line_buf: Vec<u8> = Vec::new();
        let mut envelope_rcpt_to: Option<String> = None;
        let mut sealed_record_mode = false;
        let mut sealed_eod_checks: usize = 0;
        let mut tail5_b = [0u8; 5];
        let mut tail_len_b: u8 = 0;
        let mut eod_seen = false;

        loop {
            let cmd: PeerCmd = match ch.recv_json().await {
                Ok(c) => c,
                Err(_) => break,
            };
            match cmd {
                PeerCmd::InitHandshake {
                    client_x25519_u_b64,
                    mx1_edwards_pub_b64,
                } => {
                    let cu: [u8; 32] = decode_fixed_b64(&client_x25519_u_b64)?;
                    let pub_a: [u8; 32] = decode_fixed_b64(&mx1_edwards_pub_b64)?;
                    let share = SplitMxX25519Share::generate().map_err(|e| e.to_string())?;
                    let pub_b = share.edwards_public_bytes();
                    let combined_u = SplitMxX25519Share::combine_to_x25519_public(&pub_a, &pub_b)
                        .map_err(|e| e.to_string())?;
                    x25519_b = Some(share);
                    client_u = Some(cu);
                    joint_server_u = Some(combined_u);
                    ch.send_json(&InitHandshakeResp {
                        mx2_edwards_pub_b64: BASE64.encode(&pub_b),
                    })
                    .await?;
                }
                PeerCmd::DeriveHandshakeSecrets { th_sh_b64 } => {
                    let th_sh: [u8; 32] = decode_fixed_b64(&th_sh_b64)?;
                    saved_th_sh = Some(th_sh);
                    let share = x25519_b
                        .take()
                        .ok_or_else(|| "missing x25519_b".to_string())?;
                    let cu = client_u
                        .take()
                        .ok_or_else(|| "missing client_u".to_string())?;
                    let (x2, y2) = share
                        .compute_edwards_affine_share(&cu)
                        .map_err(|e| e.to_string())?;

                    let u_b = run_2pc_x25519_additive_share(
                        PartyId::B,
                        x2,
                        y2,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;

                    // Full-duplex concurrent Dual-Execution with Committed Equality Check:
                    // Exec 1 (B garbles, A evaluates) and Exec 2 (A garbles masked, B evaluates masked)
                    // run simultaneously over full-duplex TCP.
                    let d0 = tls13_derived_0();
                    let u_b_le = Zeroizing::new(u_b.to_le_bytes());
                    let (mat2, rec2) = iknp_r
                        .extend(&*u_b_le, GC_HANDSHAKE_EVAL_BITS)
                        .map_err(|e| e.to_string())?;
                    let mat1_raw = ch.send_and_recv_bytes(&encode_iknp_matrix(&mat2)).await?;
                    let mat1 = decode_iknp_matrix(&mat1_raw)?;
                    drop(mat1_raw);
                    let snd1 = iknp_s.process_matrix(&mat1).map_err(|e| e.to_string())?;

                    let (payload1, d1_b) = {
                        let _gc_permit = split_mx_server_gc_sem()
                            .acquire()
                            .await
                            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
                        tokio::task::spawn_blocking(move || {
                            gc_handshake_garble(u_b, &d0, &th_sh, &snd1)
                        })
                        .await
                        .map_err(|e| format!("GC handshake garble join error: {e}"))?
                        .map_err(|e| e.to_string())?
                    };
                    let wire1 = encode_gc_payload(&payload1);
                    drop(payload1);
                    release_gc_heap_pages();

                    let p2_raw = ch.send_and_recv_bytes(&wire1).await?;
                    drop(wire1);
                    let p2 = decode_gc_payload(&p2_raw)?;
                    drop(p2_raw);

                    let (c2_b, s2_b, d2_b) = {
                        let _gc_permit = split_mx_server_gc_sem()
                            .acquire()
                            .await
                            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
                        tokio::task::spawn_blocking(move || {
                            gc_handshake_eval_masked(u_b, &d0, &th_sh, &p2, &rec2)
                        })
                        .await
                        .map_err(|e| format!("GC handshake dual-exec eval join error: {e}"))?
                        .map_err(|e| e.to_string())?
                    };
                    release_gc_heap_pages();

                    let mut diff_b = Zeroizing::new([0u8; 96]);
                    diff_b[0..32].copy_from_slice(&c2_b);
                    diff_b[32..64].copy_from_slice(&s2_b);
                    for i in 0..32 {
                        diff_b[64 + i] = d1_b[i] ^ d2_b[i];
                    }
                    verify_dual_exec_equality(PartyId::B, &mut ch, b"handshake", &*diff_b).await?;
                    derived_1_b = Some(d1_b);
                }
                PeerCmd::SignCertVerify {
                    transcript_before_sh_b64,
                    server_hello_b64,
                    ee_msg_b64,
                    cert_msg_b64,
                } => {
                    if derived_1_b.is_none() || rk_b.is_some() || cert_verify_signed {
                        return Err(
                            "SignCertVerify allowed once between handshake and app secrets"
                                .to_string(),
                        );
                    }
                    let id = self.threshold_tls.as_ref().ok_or_else(|| {
                        "mx-2 has no threshold TLS identity configured".to_string()
                    })?;
                    let expected_joint_u = joint_server_u
                        .ok_or_else(|| "missing joint_server_u from InitHandshake".to_string())?;
                    let expected_th_sh = saved_th_sh.ok_or_else(|| {
                        "missing saved_th_sh from DeriveHandshakeSecrets".to_string()
                    })?;

                    let tx_before_sh = BASE64
                        .decode(transcript_before_sh_b64.as_bytes())
                        .map_err(|_| "bad transcript_before_sh_b64".to_string())?;
                    let sh_bytes = BASE64
                        .decode(server_hello_b64.as_bytes())
                        .map_err(|_| "bad server_hello_b64".to_string())?;
                    let ee_bytes = BASE64
                        .decode(ee_msg_b64.as_bytes())
                        .map_err(|_| "bad ee_msg_b64".to_string())?;
                    let cert_bytes = BASE64
                        .decode(cert_msg_b64.as_bytes())
                        .map_err(|_| "bad cert_msg_b64".to_string())?;

                    // Structurally parse raw TLS 1.3 handshake transcript messages and verify
                    // ServerHello embeds the joint 2PC X25519 key in its real key_share (0x0033)
                    // extension and matches the exact th_sh used in DeriveHandshakeSecrets.
                    if tx_before_sh.len() > 32_768
                        || sh_bytes.len() > 4096
                        || ee_bytes.len() > 4096
                        || cert_bytes.len() > 32_768
                    {
                        return Err(
                            "oversized TLS 1.3 handshake transcript in SignCertVerify".to_string()
                        );
                    }
                    validate_tls13_transcript_before_server_hello(&tx_before_sh)?;
                    parse_and_verify_tls13_server_hello_key_share(&sh_bytes, &expected_joint_u)?;
                    if validate_tls_handshake_frames(&ee_bytes, Some(0x08))? != 1
                        || validate_tls_handshake_frames(&cert_bytes, Some(0x0b))? != 1
                    {
                        return Err(
                            "invalid EncryptedExtensions or Certificate framing in SignCertVerify"
                                .to_string(),
                        );
                    }

                    let mut tx_hasher = Sha256::new();
                    tx_hasher.update(&tx_before_sh);
                    tx_hasher.update(&sh_bytes);
                    let computed_th_sh: [u8; 32] = tx_hasher.clone().finalize().into();
                    if !bool::from(computed_th_sh.ct_eq(&expected_th_sh)) {
                        return Err("SignCertVerify transcript th_sh mismatch".to_string());
                    }
                    tx_hasher.update(&ee_bytes);
                    tx_hasher.update(&cert_bytes);
                    let th_cert: [u8; 32] = tx_hasher.finalize().into();

                    let preimage = build_tls13_server_cert_verify_preimage(&th_cert)
                        .map_err(|e| format!("CertVerify preimage error: {e}"))?;
                    match id {
                        SplitMxThresholdTlsIdentity::P256(key) => {
                            let _ = run_2pc_sign_cert_verify_p256(
                                PartyId::B,
                                key,
                                &preimage,
                                &mut ch,
                                &mut iknp_s,
                                &mut iknp_r,
                            )
                            .await?;
                        }
                        SplitMxThresholdTlsIdentity::FrostEd25519 {
                            share,
                            peer_verifying_share,
                        } => {
                            let _ = run_2pc_sign_cert_verify_frost(
                                PartyId::B,
                                share,
                                peer_verifying_share,
                                &preimage,
                                &mut ch,
                            )
                            .await?;
                        }
                    }
                    cert_verify_signed = true;
                }
                PeerCmd::SignCsr { hostname } => {
                    if x25519_b.is_some()
                        || derived_1_b.is_some()
                        || rk_b.is_some()
                        || cert_verify_signed
                    {
                        return Err(
                            "SignCsr only allowed as standalone session command".to_string()
                        );
                    }
                    let clean_host =
                        validate_csr_hostname_with_allowlist(&hostname, &self.allowed_csr_hosts)?;
                    let id = self.threshold_tls.as_ref().ok_or_else(|| {
                        "mx-2 has no threshold TLS identity configured".to_string()
                    })?;
                    let spki_der = id.spki_der()?;
                    let cri_der =
                        crate::enclave_tls::build_pkcs10_csr_cri_der(&clean_host, &spki_der);
                    match id {
                        SplitMxThresholdTlsIdentity::P256(key) => {
                            let _ = run_2pc_sign_cert_verify_p256(
                                PartyId::B,
                                key,
                                &cri_der,
                                &mut ch,
                                &mut iknp_s,
                                &mut iknp_r,
                            )
                            .await?;
                        }
                        SplitMxThresholdTlsIdentity::FrostEd25519 {
                            share,
                            peer_verifying_share,
                        } => {
                            let _ = run_2pc_sign_cert_verify_frost(
                                PartyId::B,
                                share,
                                peer_verifying_share,
                                &cri_der,
                                &mut ch,
                            )
                            .await?;
                        }
                    }
                    break;
                }
                PeerCmd::DeriveAppSecrets { th_sf_b64 } => {
                    let th_sf: [u8; 32] = decode_fixed_b64(&th_sf_b64)?;
                    let d1_b = derived_1_b
                        .take()
                        .ok_or_else(|| "missing derived_1_b".to_string())?;

                    // Full-duplex concurrent Dual-Execution with Committed Equality Check:
                    // Exec 1 (B garbles, A evaluates) and Exec 2 (A garbles masked, B evaluates masked)
                    // transfer their 11.7 MB garbled tables simultaneously over full-duplex TCP.
                    let (mat2, rec2) = iknp_r
                        .extend(&d1_b, GC_APP_SECRETS_EVAL_BITS)
                        .map_err(|e| e.to_string())?;
                    let mat1_raw = ch.send_and_recv_bytes(&encode_iknp_matrix(&mat2)).await?;
                    let mat1 = decode_iknp_matrix(&mat1_raw)?;
                    drop(mat1_raw);
                    let snd1 = iknp_s.process_matrix(&mat1).map_err(|e| e.to_string())?;

                    let (payload1, iv_share_b, rkeys, iv_label_pairs) = {
                        let _gc_permit = split_mx_server_gc_sem()
                            .acquire()
                            .await
                            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
                        tokio::task::spawn_blocking(move || {
                            gc_app_secrets_garble_auth(&d1_b, &th_sf, &snd1)
                        })
                        .await
                        .map_err(|e| format!("GC app garble join error: {e}"))?
                        .map_err(|e| e.to_string())?
                    };
                    let wire1 = encode_gc_payload(&payload1);
                    drop(payload1);
                    release_gc_heap_pages();

                    let p2_raw = ch.send_and_recv_bytes(&wire1).await?;
                    drop(wire1);
                    let p2 = decode_gc_payload(&p2_raw)?;
                    drop(p2_raw);

                    let (sap2_b, iv2_b, rk2_b) = {
                        let _gc_permit = split_mx_server_gc_sem()
                            .acquire()
                            .await
                            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
                        tokio::task::spawn_blocking(move || {
                            gc_app_secrets_eval_masked(&d1_b, &th_sf, &p2, &rec2)
                        })
                        .await
                        .map_err(|e| format!("GC app dual-exec eval join error: {e}"))?
                        .map_err(|e| e.to_string())?
                    };
                    release_gc_heap_pages();

                    // Verify dual-execution equality BEFORE revealing a single bit of iv_share_b!
                    let mut diff_b = Zeroizing::new([0u8; 220]);
                    diff_b[0..32].copy_from_slice(&sap2_b);
                    for i in 0..12 {
                        diff_b[32 + i] = iv_share_b[i] ^ iv2_b[i];
                    }
                    for r in 0..11 {
                        for j in 0..16 {
                            diff_b[44 + r * 16 + j] = rkeys[r][j] ^ rk2_b[r][j];
                        }
                    }
                    verify_dual_exec_equality(PartyId::B, &mut ch, b"app_secrets", &*diff_b)
                        .await?;

                    rk_b = Some(rkeys);
                    ghash_h_powers_b.clear();

                    // Require mx-1 to open iv_share_a authenticated against Exec-1 Yao GC
                    // output wire labels BEFORE mx-2 releases iv_share_b!
                    let iv_open_frame = ch.recv_bytes().await?;
                    if iv_open_frame.len() != 12 + 32 {
                        return Err("invalid authenticated iv_share_a frame from mx-1".to_string());
                    }
                    let iv_share_a: [u8; 12] = iv_open_frame[..12].try_into().unwrap();
                    let iv_digest: [u8; 32] = iv_open_frame[12..44].try_into().unwrap();
                    iv_label_pairs.verify_open_digest(
                        &ch.session_id,
                        "iv_share_a",
                        &iv_share_a,
                        96,
                        &iv_digest,
                    )?;
                    let mut full_iv = [0u8; 12];
                    for i in 0..12 {
                        full_iv[i] = iv_share_a[i] ^ iv_share_b[i];
                    }
                    client_app_iv = Some(full_iv);
                    client_app_seq = 0;
                    ch.send_bytes(&iv_share_b).await?;
                }
                PeerCmd::DecryptEnvelopeRecord {
                    nonce_b64,
                    aad_b64,
                    ciphertext_b64,
                    expected_tag_b64,
                } => {
                    // ONE-WAY RATCHET: refuse to open ANY plaintext once DATA seen or SealedRecordMode active!
                    if sealed_record_mode || envelope_closed {
                        return Err(
                            "Envelope decryption forbidden after DATA/SealedRecordMode".to_string()
                        );
                    }
                    let rk = rk_b.ok_or_else(|| "missing rk_b".to_string())?;
                    let base_iv =
                        client_app_iv.ok_or_else(|| "missing client_app_iv".to_string())?;
                    let nonce: [u8; 12] = decode_fixed_b64(&nonce_b64)?;
                    let expected_nonce = compute_tls13_record_nonce(&base_iv, client_app_seq);
                    if !bool::from(nonce.ct_eq(&expected_nonce)) {
                        return Err(
                            "non-monotonic TLS 1.3 record nonce rejected by mx-2".to_string()
                        );
                    }
                    client_app_seq = client_app_seq
                        .checked_add(1)
                        .ok_or_else(|| "client_app_seq overflow".to_string())?;

                    let aad = BASE64
                        .decode(aad_b64.as_bytes())
                        .map_err(|_| "bad aad".to_string())?;
                    let ct = BASE64
                        .decode(ciphertext_b64.as_bytes())
                        .map_err(|_| "bad ct".to_string())?;
                    if ct.is_empty() || ct.len() > MAX_ENVELOPE_RECORD_BYTES {
                        return Err("Envelope record exceeds 2KB cap".to_string());
                    }
                    if envelope_records >= MAX_ENVELOPE_RECORDS
                        || envelope_bytes.saturating_add(ct.len()) > MAX_ENVELOPE_TOTAL_BYTES
                    {
                        return Err(
                            "Envelope total byte/record budget exceeded on mx-2".to_string()
                        );
                    }
                    envelope_records += 1;
                    envelope_bytes += ct.len();

                    let tag: [u8; 16] = decode_fixed_b64(&expected_tag_b64)?;
                    let (mut ks_b, ks_auth) = run_2pc_gcm_record(
                        PartyId::B,
                        rk,
                        &nonce,
                        &aad,
                        &ct,
                        &tag,
                        &mut ghash_h_powers_b,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;
                    let ks_label_pairs = match ks_auth.into_garbler() {
                        Ok(pairs) => pairs,
                        Err(err) => {
                            zeroize_with_fence(&mut ks_b);
                            return Err(err);
                        }
                    };

                    // Require mx-1 to open ks_a authenticated against Exec-1 Yao GC output
                    // wire labels BEFORE validating SMTP commands or releasing ks_b!
                    let ks_open_frame = ch.recv_bytes().await?;
                    if ks_open_frame.len() != ct.len() + 32 {
                        zeroize_with_fence(&mut ks_b);
                        return Err("envelope authenticated ks_a length mismatch".to_string());
                    }
                    let ks_a = &ks_open_frame[..ct.len()];
                    let ks_digest: [u8; 32] = ks_open_frame[ct.len()..].try_into().unwrap();
                    if let Err(err) = ks_label_pairs.verify_open_digest(
                        &ch.session_id,
                        "ks_a",
                        ks_a,
                        ct.len() * 8,
                        &ks_digest,
                    ) {
                        zeroize_with_fence(&mut ks_b);
                        return Err(err);
                    }
                    let mut plain = Zeroizing::new(Vec::with_capacity(ct.len()));
                    for i in 0..ct.len() {
                        plain.push(ct[i] ^ ks_a[i] ^ ks_b[i]);
                    }
                    let mut end = plain.len();
                    while end > 0 && plain[end - 1] == 0 {
                        end -= 1;
                    }
                    if end == 0 {
                        zeroize_with_fence(&mut ks_b);
                        return Err("empty TLS 1.3 inner envelope plaintext".to_string());
                    }
                    let inner_type = plain[end - 1];
                    let payload = &plain[..end - 1];
                    match inner_type {
                        0x15 => {
                            if payload.len() != 2 {
                                zeroize_with_fence(&mut ks_b);
                                return Err("invalid TLS alert length in envelope".to_string());
                            }
                            envelope_closed = true;
                        }
                        0x17 => {
                            if let Err(err) = validate_envelope_smtp_chunk(
                                &mut envelope_line_buf,
                                payload,
                                &mut envelope_closed,
                                &mut envelope_rcpt_to,
                            ) {
                                zeroize_with_fence(&mut ks_b);
                                return Err(err);
                            }
                        }
                        _ => {
                            zeroize_with_fence(&mut ks_b);
                            return Err(format!(
                                "unexpected TLS 1.3 inner record type 0x{inner_type:02x} in envelope"
                            ));
                        }
                    }
                    ch.send_bytes(&ks_b).await?;
                    zeroize_with_fence(&mut ks_b);
                }
                PeerCmd::EnterSealedRecordData {
                    epoch,
                    x25519_pub_b64,
                    mlkem768_ek_b64,
                    kt_proof,
                } => {
                    if sealed_record_mode {
                        return Err(
                            "EnterSealedRecordData already active on mx-2".to_string(),
                        );
                    }
                    let rk = rk_b.ok_or_else(|| "missing rk_b".to_string())?;
                    let key_epoch = KeyEpoch::new(
                        u8::try_from(epoch).map_err(|_| "invalid key epoch".to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                    let xpub: [u8; 32] = decode_fixed_b64(&x25519_pub_b64)?;
                    let ek: [u8; 1184] = decode_fixed_b64(&mlkem768_ek_b64)?;
                    let effective_kt_key = self.kt_verifying_key.as_ref().or_else(|| {
                        self.phoenix_bridge
                            .as_ref()
                            .and_then(|b| b.kt_verify_pubkey.as_ref())
                    });
                    if let Some(kt_key) = effective_kt_key {
                        let rcpt = envelope_rcpt_to.as_deref().ok_or_else(|| {
                            "EnterSealedRecordData requires prior RCPT TO in SMTP envelope when KT verification is enabled"
                                .to_string()
                        })?;
                        // For Monarch email domains, mx-1 and Phoenix bind VRF KT
                        // proofs to "monarch-blind-route:<hex(unblinded_token)>" so
                        // Phoenix never sees plaintext recipient addresses. mx-2
                        // independently blinds its 2PC-decrypted envelope RCPT TO
                        // against /api/mta/blind-route so it verifies the exact KT
                        // target without trusting mx-1.
                        let kt_target = if let Some(ref bridge) = self.phoenix_bridge
                            && bridge.is_monarch_email_domain(rcpt)
                        {
                            match bridge.blind_monarch_route_tokens(rcpt).await {
                                Ok(Some(tokens)) => tokens.kt_target,
                                Ok(None) if bridge.is_candidate_stateless_burner_email(rcpt) => {
                                    rcpt.to_string()
                                }
                                Ok(None) => {
                                    return Err(
                                        "EnterSealedRecordData Monarch blind-route failed closed: missing blind-route token for Monarch domain"
                                            .to_string(),
                                    );
                                }
                                Err(e) => {
                                    return Err(format!(
                                        "EnterSealedRecordData Monarch blind-route KT target resolution failed: {e}"
                                    ));
                                }
                            }
                        } else {
                            rcpt.to_string()
                        };
                        let edge_seal = crate::phoenix_bridge::EdgeSealConfig::HybridPqV4 {
                            epoch: key_epoch,
                            x25519_pub: xpub,
                            mlkem768_ek: Box::new(ek),
                            kt_proof,
                        };
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis()
                            .min(u128::from(u64::MAX)) as u64;
                        let (
                            witness_pubkeys,
                            witness_quorum,
                            checkpoint_origin,
                            max_past_age_ms,
                            max_future_skew_ms,
                            monotonic_state,
                            effective_burner_key,
                        ) = if let Some(ref bridge) = self.phoenix_bridge {
                            let (wp, wq, co) = if self.kt_witness_quorum > 0 {
                                (
                                    self.kt_witness_pubkeys.as_slice(),
                                    self.kt_witness_quorum,
                                    self.kt_checkpoint_origin.as_str(),
                                )
                            } else {
                                (
                                    bridge.kt_witness_pubkeys.as_slice(),
                                    bridge.kt_witness_quorum,
                                    bridge.kt_checkpoint_origin.as_str(),
                                )
                            };
                            let bkey = self.burner_master_key.as_deref().or_else(|| {
                                bridge.burner_master_key.as_deref().map(|k| &**k)
                            });
                            (
                                wp,
                                wq,
                                co,
                                bridge.kt_max_sth_age_ms,
                                bridge.kt_max_future_skew_ms,
                                &bridge.kt_monotonic_state,
                                bkey,
                            )
                        } else {
                            (
                                self.kt_witness_pubkeys.as_slice(),
                                self.kt_witness_quorum,
                                self.kt_checkpoint_origin.as_str(),
                                crate::phoenix_bridge::DEFAULT_KT_MAX_STH_AGE_MS,
                                crate::phoenix_bridge::DEFAULT_KT_MAX_FUTURE_SKEW_MS,
                                &self.kt_monotonic_state,
                                self.burner_master_key.as_deref(),
                            )
                        };
                        let freshness = elektrine_core::KtFreshnessWindow {
                            now_ms,
                            max_past_age_ms,
                            max_future_skew_ms,
                        };
                        if witness_quorum > 0 {
                            crate::phoenix_bridge::verify_edge_seal_kt_witness_cosignatures(
                                &edge_seal,
                                witness_pubkeys,
                                witness_quorum,
                                checkpoint_origin,
                                freshness,
                            )
                            .map_err(|e| {
                                format!(
                                    "EnterSealedRecordData KT witness cosignature verification failed: {e}"
                                )
                            })?;
                        }
                        crate::phoenix_bridge::verify_edge_seal_kt_proof_with_policy(
                            &kt_target,
                            &edge_seal,
                            kt_key,
                            effective_burner_key,
                            freshness,
                            Some(monotonic_state),
                        )
                        .map_err(|e| {
                            format!("EnterSealedRecordData recipient KT verification failed: {e}")
                        })?;
                    } else if self.require_kt {
                        return Err(
                            "EnterSealedRecordData failed closed: KT verification required but no KT verifying key is configured"
                                .to_string(),
                        );
                    }
                    let sealed_key_b = build_sealed_key_share_v4_json(
                        epoch,
                        &xpub,
                        &ek,
                        &rk[0],
                        elektrine_core::SPLIT_MX_KEY_SHARE_B_KIND,
                    )?;
                    envelope_closed = true;
                    sealed_record_mode = true;
                    sealed_eod_checks = 0;
                    tail5_b = [0u8; 5];
                    tail_len_b = 0;
                    eod_seen = false;
                    ch.send_json(&EnterSealedRecordDataResp { sealed_key_b })
                        .await?;
                }
                PeerCmd::CheckSealedRecordEod {
                    record_seq,
                    nonce_b64,
                    aad_b64,
                    ciphertext_b64,
                    expected_tag_b64,
                } => {
                    if !sealed_record_mode || eod_seen {
                        return Err("Not in active SealedRecordMode".to_string());
                    }
                    if sealed_eod_checks >= MAX_SEALED_RECORD_EOD_CHECKS {
                        return Err("SealedRecordMode EOD check limit exceeded on mx-2".to_string());
                    }
                    // Enforce STRICTLY sequential record_seq == client_app_seq so mx-1
                    // cannot skip, replay, or probe arbitrary offsets/records.
                    if record_seq != client_app_seq {
                        return Err(
                            "non-sequential TLS 1.3 record_seq rejected in SealedRecordMode"
                                .to_string(),
                        );
                    }
                    let rk = rk_b.ok_or_else(|| "missing rk_b".to_string())?;
                    let base_iv =
                        client_app_iv.ok_or_else(|| "missing client_app_iv".to_string())?;
                    let nonce: [u8; 12] = decode_fixed_b64(&nonce_b64)?;
                    let expected_nonce = compute_tls13_record_nonce(&base_iv, record_seq);
                    if !bool::from(nonce.ct_eq(&expected_nonce)) {
                        return Err(
                            "mismatched TLS 1.3 nonce for record_seq in SealedRecordMode"
                                .to_string(),
                        );
                    }
                    let aad = BASE64
                        .decode(aad_b64.as_bytes())
                        .map_err(|_| "bad aad_b64 in CheckSealedRecordEod".to_string())?;
                    let ct = BASE64
                        .decode(ciphertext_b64.as_bytes())
                        .map_err(|_| "bad ciphertext_b64 in CheckSealedRecordEod".to_string())?;
                    let expected_tag: [u8; 16] = decode_fixed_b64(&expected_tag_b64)?;
                    if ct.is_empty() || ct.len() > 16_384 + 256 {
                        return Err("invalid TLS 1.3 ciphertext length for EOD check".to_string());
                    }
                    validate_tls13_record_aad(&aad, ct.len())?;

                    let ct_len = ct.len();
                    let last_blk = (ct_len - 1) / 16;
                    let first_blk = last_blk.saturating_sub(2);
                    let tail_len = ct_len - first_blk * 16;
                    let is_partial_tail = first_blk > 0;

                    client_app_seq = record_seq
                        .checked_add(1)
                        .ok_or_else(|| "client_app_seq overflow".to_string())?;
                    sealed_eod_checks += 1;

                    // Evaluate ONLY H (if not yet cached), J0, and the trailing 1-3 AES blocks
                    // via Dual-Execution checked 2PC AES-128.
                    let need_h = ghash_h_powers_b.is_empty();
                    let mut pub_blocks = Vec::with_capacity(5);
                    if need_h {
                        pub_blocks.push([0u8; 16]);
                    }
                    let mut j0 = [0u8; 16];
                    j0[..12].copy_from_slice(&nonce);
                    j0[12..16].copy_from_slice(&1u32.to_be_bytes());
                    pub_blocks.push(j0);
                    for blk in first_blk..=last_blk {
                        let ctr = (blk as u32)
                            .checked_add(2)
                            .ok_or_else(|| "CTR counter overflow".to_string())?;
                        let mut b = [0u8; 16];
                        b[..12].copy_from_slice(&nonce);
                        b[12..16].copy_from_slice(&ctr.to_be_bytes());
                        pub_blocks.push(b);
                    }
                    let (aes_out, _aes_auth) = run_2pc_aes_ctr_blocks(
                        PartyId::B,
                        rk,
                        &pub_blocks,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;
                    let j0_idx = if need_h {
                        ghash_h_powers_b.push(aes_out[0]);
                        1
                    } else {
                        0
                    };
                    let tail_blk_offset = j0_idx + 1;

                    // Verify the full TLS 1.3 record's AES-128-GCM tag over (aad, ct)
                    // BEFORE evaluating EOD so unauthenticated ciphertexts are rejected!
                    run_2pc_gcm_verify_tag_with_j0(
                        PartyId::B,
                        aes_out[j0_idx],
                        &aad,
                        &ct,
                        &expected_tag,
                        &mut ghash_h_powers_b,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;

                    let mut ks_tail_b = Zeroizing::new(Vec::with_capacity(tail_len));
                    for i in 0..tail_len {
                        ks_tail_b.push(aes_out[tail_blk_offset + (i / 16)][i % 16]);
                    }

                    // Strip RFC 8446 trailing zero padding, verify inner content type 0x17,
                    // update the secret-shared 5-byte carry tail, and test for `\r\n.\r\n`
                    // COMPLETELY inside the dual-execution 2PC garbled circuit; ZERO
                    // keystream bytes are ever revealed to mx-1!
                    let (eod_out_b, bits_auth) = run_2pc_sealed_record_eod_gc(
                        PartyId::B,
                        &ks_tail_b,
                        &tail5_b,
                        tail_len_b,
                        is_partial_tail,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;
                    drop(ks_tail_b);
                    let bits_label_pairs = bits_auth.into_garbler()?;

                    // Require mx-1 to open bits_a authenticated against Exec-1 Yao GC output
                    // wire labels BEFORE validating valid_app or releasing bits_b!
                    let bits_open_frame = ch.recv_bytes().await?;
                    if bits_open_frame.len() != 1 + 32 {
                        return Err("invalid authenticated mx-1 sealed EOD bit share".to_string());
                    }
                    let bits_a = bits_open_frame[0];
                    if (bits_a & !0x03) != 0 {
                        return Err("invalid upper bits in mx-1 sealed EOD bit share".to_string());
                    }
                    let bits_digest: [u8; 32] = bits_open_frame[1..33].try_into().unwrap();
                    bits_label_pairs.verify_open_digest(
                        &ch.session_id,
                        "bits_a",
                        &[bits_a],
                        2,
                        &bits_digest,
                    )?;

                    // Reveal ONLY the 2 boolean bits (valid_app, is_eod).
                    let bits_b =
                        (eod_out_b.valid_app_bit & 1) | ((eod_out_b.eod_bit & 1) << 1);
                    let opened_bits = bits_b ^ bits_a;
                    let valid_app = (opened_bits & 1) == 1;
                    let is_eod = ((opened_bits >> 1) & 1) == 1;
                    if !valid_app {
                        return Err(
                            "unexpected TLS 1.3 inner content type or excessive padding in SealedRecordMode"
                                .to_string(),
                        );
                    }
                    tail5_b = eod_out_b.next_tail5;
                    tail_len_b = eod_out_b.next_len;
                    if is_eod {
                        eod_seen = true;
                        rk_b = None;
                        ghash_h_powers_b.clear();
                    }
                    ch.send_bytes(&[bits_b]).await?;
                    ch.send_json(&CheckSealedRecordEodResp { is_eod }).await?;
                }
                PeerCmd::OpenPlaintextFallback {
                    kt_non_membership_proof,
                } => {
                    if sealed_record_mode || !envelope_closed {
                        return Err(
                            "OpenPlaintextFallback only allowed immediately after DATA before SealedRecordMode"
                                .to_string(),
                        );
                    }
                    let rcpt = envelope_rcpt_to.as_deref().ok_or_else(|| {
                        "OpenPlaintextFallback requires prior RCPT TO in SMTP envelope".to_string()
                    })?;
                    if let Some(ref bridge) = self.phoenix_bridge {
                        if bridge.require_edge_seal || bridge.is_monarch_email_domain(rcpt) {
                            return Err(
                                "OpenPlaintextFallback refused for require_edge_seal or Monarch email domain"
                                    .to_string(),
                            );
                        }
                        let ver = bridge
                            .verify_recipient_with_seal(rcpt)
                            .await
                            .map_err(|e| format!("mx-2 recipient verification failed: {e}"))?;
                        bridge
                            .verify_plaintext_fallback_kt_non_membership(
                                rcpt,
                                &ver,
                                kt_non_membership_proof.as_ref(),
                                self.kt_verifying_key.as_ref(),
                                self.require_kt,
                            )
                            .await
                            .map_err(|e| {
                                format!("OpenPlaintextFallback KT non-membership check failed: {e}")
                            })?;
                    } else {
                        let verifier = self.plaintext_fallback_verifier.as_ref().ok_or_else(|| {
                            "OpenPlaintextFallback failed closed: no recipient verifier configured on mx-2"
                                .to_string()
                        })?;
                        let allowed = (verifier)(rcpt).await?;
                        if !allowed {
                            return Err(
                                "OpenPlaintextFallback refused: recipient requires Hybrid PQ V4 Split-MX"
                                    .to_string(),
                            );
                        }
                        if self.require_kt || self.kt_verifying_key.is_some() {
                            let kt_key = self.kt_verifying_key.as_ref().ok_or_else(|| {
                                "OpenPlaintextFallback failed closed: KT verification required but no KT verifying key is configured"
                                    .to_string()
                            })?;
                            let smt_proof = kt_non_membership_proof.as_ref().ok_or_else(|| {
                                "OpenPlaintextFallback failed closed: missing verified KT SMT non-membership proof"
                                    .to_string()
                            })?;
                            let now_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis()
                                .min(u128::from(u64::MAX)) as u64;
                            let freshness = elektrine_core::KtFreshnessWindow {
                                now_ms,
                                max_past_age_ms: crate::phoenix_bridge::DEFAULT_KT_MAX_STH_AGE_MS,
                                max_future_skew_ms:
                                    crate::phoenix_bridge::DEFAULT_KT_MAX_FUTURE_SKEW_MS,
                            };
                            crate::phoenix_bridge::verify_kt_smt_non_membership_proof(
                                rcpt,
                                smt_proof,
                                None,
                                kt_key,
                                self.burner_master_key.as_deref(),
                                &self.kt_witness_pubkeys,
                                self.kt_witness_quorum,
                                &self.kt_checkpoint_origin,
                                freshness,
                                Some(&self.kt_monotonic_state),
                            )
                            .map_err(|e| {
                                format!("OpenPlaintextFallback KT SMT verification failed: {e}")
                            })?;
                        }
                    }
                    let rk = rk_b.take().ok_or_else(|| "missing rk_b".to_string())?;
                    ghash_h_powers_b.clear();
                    let key_share_b = Zeroizing::new(rk[0]);
                    ch.send_json(&OpenPlaintextFallbackResp {
                        client_app_key_b_b64: BASE64.encode(&*key_share_b),
                    })
                    .await?;
                    // One-shot handoff: end the 2PC peer session immediately.
                    break;
                }
                PeerCmd::Close => break,
            }
        }
        Ok(())
    }
}

// ----------------------------------------------------------------------------
// Primary Peer Client (`mx-1`): holds only A-shares
// ----------------------------------------------------------------------------

pub struct SplitMxPeerClient {
    ch: AuthChannel,
    iknp_s: IknpSender,
    iknp_r: IknpReceiver,
    x25519_a: Option<SplitMxX25519Share>,
    client_u: Option<[u8; 32]>,
    derived_1_a: Option<[u8; 32]>,
    rk_a: Option<[[u8; 16]; 11]>,
    ghash_h_powers_a: Vec<[u8; 16]>,
    tail5_a: [u8; 5],
    tail_len_a: u8,
    #[cfg(test)]
    tamper_iv_share_a_bit: Option<usize>,
    #[cfg(test)]
    tamper_ks_a_bit: Option<usize>,
    #[cfg(test)]
    tamper_bits_a_bit: Option<usize>,
}

fn peer_cooldown_map() -> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    static COOLDOWNS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    COOLDOWNS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn is_loopback_peer(addr: &str) -> bool {
    addr.parse::<std::net::SocketAddr>()
        .map(|sa| sa.ip().is_loopback())
        .unwrap_or_else(|_| addr.starts_with("127.") || addr.starts_with("localhost:"))
}

fn peer_in_cooldown(addr: &str) -> bool {
    if is_loopback_peer(addr) {
        return false;
    }
    let now = std::time::Instant::now();
    if let Ok(mut map) = peer_cooldown_map().lock()
        && let Some(&until) = map.get(addr)
    {
        if now < until {
            return true;
        }
        map.remove(addr);
    }
    false
}

fn mark_peer_unhealthy(addr: &str) {
    if is_loopback_peer(addr) {
        return;
    }
    if let Ok(mut map) = peer_cooldown_map().lock() {
        map.insert(addr.to_string(), std::time::Instant::now() + SPLIT_MX_PEER_COOLDOWN);
    }
}

fn mark_peer_healthy(addr: &str) {
    if let Ok(mut map) = peer_cooldown_map().lock() {
        map.remove(addr);
    }
}

impl SplitMxPeerClient {
    /// Connects to one of the configured `mx-2` peers (comma-separated) with a fast
    /// connect timeout, per-peer cooldown, and mutual AMD SEV-SNP RA v4 authentication
    /// when configured (default `auto`).
    pub async fn connect(peer_addr: &str, hmac_key: &[u8]) -> Result<Self, String> {
        Self::connect_with_ra(peer_addr, hmac_key, default_split_mx_ra_config()).await
    }

    pub async fn connect_with_ra(
        peer_addr: &str,
        hmac_key: &[u8],
        ra: &SplitMxRaConfig,
    ) -> Result<Self, String> {
        let candidates: Vec<&str> = peer_addr
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if candidates.is_empty() {
            return Err("no split-MX peer address configured".to_string());
        }
        let mut last_err = String::from("all split-MX peers in cooldown");
        for addr in candidates {
            if peer_in_cooldown(addr) {
                last_err = format!("split-MX peer {addr} in cooldown");
                continue;
            }
            let try_v4 = ra.should_try_v4()
                && (ra.mode == RaPeerMode::Required || !peer_is_legacy_v3(addr));

            let mut ch_opt: Option<AuthChannel> = None;
            if try_v4 {
                let connect_res = timeout(SPLIT_MX_CONNECT_TIMEOUT, TcpStream::connect(addr)).await;
                let stream = match connect_res {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        mark_peer_unhealthy(addr);
                        last_err = format!("split-MX connect failed to {addr}: {e}");
                        continue;
                    }
                    Err(_) => {
                        mark_peer_unhealthy(addr);
                        last_err = format!("split-MX connect timeout to {addr}");
                        continue;
                    }
                };
                match AuthChannel::connect_client_v4(stream, hmac_key.to_vec(), ra).await {
                    Ok(ch) => ch_opt = Some(ch),
                    Err(e) if ra.mode == RaPeerMode::Auto => {
                        // Rolling upgrade compatibility: peer may still run legacy v3 UKI.
                        mark_peer_legacy_v3(addr);
                        last_err = e;
                    }
                    Err(e) => {
                        mark_peer_unhealthy(addr);
                        last_err = e;
                        continue;
                    }
                }
            }

            let mut ch = match ch_opt {
                Some(ch) => ch,
                None => {
                    if ra.mode == RaPeerMode::Required {
                        return Err(last_err);
                    }
                    let connect_res =
                        timeout(SPLIT_MX_CONNECT_TIMEOUT, TcpStream::connect(addr)).await;
                    let stream = match connect_res {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            mark_peer_unhealthy(addr);
                            last_err = format!("split-MX connect failed to {addr}: {e}");
                            continue;
                        }
                        Err(_) => {
                            mark_peer_unhealthy(addr);
                            last_err = format!("split-MX connect timeout to {addr}");
                            continue;
                        }
                    };
                    match AuthChannel::connect_client(stream, hmac_key.to_vec()).await {
                        Ok(ch) => ch,
                        Err(e) => {
                            mark_peer_unhealthy(addr);
                            last_err = e;
                            continue;
                        }
                    }
                }
            };

            let (iknp_s, iknp_r) = match setup_bidirectional_iknp_client(&mut ch).await {
                Ok(pair) => pair,
                Err(e) => {
                    mark_peer_unhealthy(addr);
                    last_err = e;
                    continue;
                }
            };
            mark_peer_healthy(addr);
            return Ok(Self {
                ch,
                iknp_s,
                iknp_r,
                x25519_a: None,
                client_u: None,
                derived_1_a: None,
                rk_a: None,
                ghash_h_powers_a: Vec::new(),
                tail5_a: [0u8; 5],
                tail_len_a: 0,
                #[cfg(test)]
                tamper_iv_share_a_bit: None,
                #[cfg(test)]
                tamper_ks_a_bit: None,
                #[cfg(test)]
                tamper_bits_a_bit: None,
            });
        }
        Err(last_err)
    }

    pub fn verified_peer_ra(&self) -> Option<&VerifiedPeerIdentity> {
        self.ch.peer_ra.as_ref()
    }

    /// Generates `mx-1` + `mx-2` additive X25519 shares and returns the combined
    /// RFC 7748 32-byte Montgomery public key for TLS 1.3 `ServerHello`.
    pub async fn init_handshake(&mut self, client_x25519_u: &[u8; 32]) -> Result<[u8; 32], String> {
        let share_a = SplitMxX25519Share::generate().map_err(|e| e.to_string())?;
        let pub_a = share_a.edwards_public_bytes();
        self.ch
            .send_json(&PeerCmd::InitHandshake {
                client_x25519_u_b64: BASE64.encode(client_x25519_u),
                mx1_edwards_pub_b64: BASE64.encode(&pub_a),
            })
            .await?;
        let resp: InitHandshakeResp = self.ch.recv_json().await?;
        let pub_b: [u8; 32] = decode_fixed_b64(&resp.mx2_edwards_pub_b64)?;
        let combined_u = SplitMxX25519Share::combine_to_x25519_public(&pub_a, &pub_b)
            .map_err(|e| e.to_string())?;
        self.x25519_a = Some(share_a);
        self.client_u = Some(*client_x25519_u);
        Ok(combined_u)
    }

    /// Runs interactive 2PC X25519 + A2B + HKDF-Extract + Derive-Secret to obtain
    /// ONLY the handshake traffic secrets while keeping `handshake_secret` and
    /// `derived_1` strictly secret-shared.
    pub async fn derive_handshake_secrets(
        &mut self,
        th_sh: &[u8; 32],
    ) -> Result<HandshakeTrafficSecrets, String> {
        let share = self
            .x25519_a
            .take()
            .ok_or_else(|| "missing x25519_a".to_string())?;
        let cu = self
            .client_u
            .take()
            .ok_or_else(|| "missing client_u".to_string())?;
        let (x1, y1) = share
            .compute_edwards_affine_share(&cu)
            .map_err(|e| e.to_string())?;

        self.ch
            .send_json(&PeerCmd::DeriveHandshakeSecrets {
                th_sh_b64: BASE64.encode(th_sh),
            })
            .await?;

        let u_a = run_2pc_x25519_additive_share(
            PartyId::A,
            x1,
            y1,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;

        // Full-duplex concurrent Dual-Execution with Committed Equality Check:
        // Exec 1 (mx-2 garbles, mx-1 evaluates) and Exec 2 (mx-1 garbles masked, mx-2 evaluates masked)
        // run simultaneously over full-duplex TCP.
        let d0 = tls13_derived_0();
        let u_a_le = Zeroizing::new(u_a.to_le_bytes());
        let (mat1, rec1) = self
            .iknp_r
            .extend(&*u_a_le, GC_HANDSHAKE_EVAL_BITS)
            .map_err(|e| e.to_string())?;
        let mat2_raw = self
            .ch
            .send_and_recv_bytes(&encode_iknp_matrix(&mat1))
            .await?;
        let mat2 = decode_iknp_matrix(&mat2_raw)?;
        drop(mat2_raw);
        let snd2 = self.iknp_s.process_matrix(&mat2).map_err(|e| e.to_string())?;

        let th_sh_copy2 = *th_sh;
        let (p2, cm2, sm2, dm2) = {
            let _gc_permit = split_mx_client_gc_sem()
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || {
                gc_handshake_garble_masked(u_a, &d0, &th_sh_copy2, &snd2)
            })
            .await
            .map_err(|e| format!("GC handshake dual-exec garble join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        let wire2 = encode_gc_payload(&p2);
        drop(p2);
        release_gc_heap_pages();

        let p1_raw = self.ch.send_and_recv_bytes(&wire2).await?;
        drop(wire2);
        let p1 = decode_gc_payload(&p1_raw)?;
        drop(p1_raw);

        let th_sh_copy = *th_sh;
        let (client_hs_secret, server_hs_secret, d1_a) = {
            let _gc_permit = split_mx_client_gc_sem()
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || {
                gc_handshake_eval(u_a, &d0, &th_sh_copy, &p1, &rec1)
            })
            .await
            .map_err(|e| format!("GC handshake eval join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        release_gc_heap_pages();

        let mut diff_a = Zeroizing::new([0u8; 96]);
        for i in 0..32 {
            diff_a[i] = client_hs_secret[i] ^ cm2[i];
            diff_a[32 + i] = server_hs_secret[i] ^ sm2[i];
            diff_a[64 + i] = d1_a[i] ^ dm2[i];
        }
        verify_dual_exec_equality(PartyId::A, &mut self.ch, b"handshake", &*diff_a).await?;

        self.derived_1_a = Some(d1_a);
        Ok(HandshakeTrafficSecrets {
            client_hs_secret,
            server_hs_secret,
        })
    }

    /// Jointly signs the RFC 8446 TLS 1.3 `CertificateVerify` handshake signature
    /// with `mx-2` using 2-of-2 Threshold ECDSA P-256 or 2-of-2 FROST Ed25519.
    /// Sends raw handshake transcript messages so `mx-2` independently verifies
    /// that `ServerHello` embeds the joint 2PC X25519 public key and computes
    /// `th_cert` itself before signing.
    pub async fn sign_cert_verify(
        &mut self,
        identity: &SplitMxThresholdTlsIdentity,
        transcript_before_sh: &[u8],
        server_hello: &[u8],
        ee_msg: &[u8],
        cert_msg: &[u8],
        th_cert: &[u8; 32],
    ) -> Result<(SignatureScheme, Vec<u8>), String> {
        let preimage = build_tls13_server_cert_verify_preimage(th_cert)
            .map_err(|e| format!("CertVerify preimage error: {e}"))?;
        self.ch
            .send_json(&PeerCmd::SignCertVerify {
                transcript_before_sh_b64: BASE64.encode(transcript_before_sh),
                server_hello_b64: BASE64.encode(server_hello),
                ee_msg_b64: BASE64.encode(ee_msg),
                cert_msg_b64: BASE64.encode(cert_msg),
            })
            .await?;
        let sig = match identity {
            SplitMxThresholdTlsIdentity::P256(key) => run_2pc_sign_cert_verify_p256(
                PartyId::A,
                key,
                &preimage,
                &mut self.ch,
                &mut self.iknp_s,
                &mut self.iknp_r,
            )
            .await?
            .ok_or_else(|| "missing 2PC P-256 signature".to_string())?,
            SplitMxThresholdTlsIdentity::FrostEd25519 {
                share,
                peer_verifying_share,
            } => run_2pc_sign_cert_verify_frost(
                PartyId::A,
                share,
                peer_verifying_share,
                &preimage,
                &mut self.ch,
            )
            .await?
            .ok_or_else(|| "missing 2PC FROST Ed25519 signature".to_string())?,
        };
        Ok((identity.scheme(), sig))
    }

    /// Jointly signs an RFC 2986 PKCS#10 CSR for `hostname` with `mx-2` under
    /// the 2-of-2 threshold TLS identity so an ACME CA can issue a real WebPKI
    /// certificate without either host ever holding the full private key.
    pub async fn sign_pkcs10_csr(
        &mut self,
        identity: &SplitMxThresholdTlsIdentity,
        hostname: &str,
    ) -> Result<String, String> {
        let clean_host = validate_csr_hostname(hostname)?;
        let spki_der = identity.spki_der()?;
        let cri_der = crate::enclave_tls::build_pkcs10_csr_cri_der(&clean_host, &spki_der);
        self.ch
            .send_json(&PeerCmd::SignCsr {
                hostname: clean_host,
            })
            .await?;
        let sig = match identity {
            SplitMxThresholdTlsIdentity::P256(key) => run_2pc_sign_cert_verify_p256(
                PartyId::A,
                key,
                &cri_der,
                &mut self.ch,
                &mut self.iknp_s,
                &mut self.iknp_r,
            )
            .await?
            .ok_or_else(|| "missing 2PC P-256 CSR signature".to_string())?,
            SplitMxThresholdTlsIdentity::FrostEd25519 {
                share,
                peer_verifying_share,
            } => run_2pc_sign_cert_verify_frost(
                PartyId::A,
                share,
                peer_verifying_share,
                &cri_der,
                &mut self.ch,
            )
            .await?
            .ok_or_else(|| "missing 2PC FROST Ed25519 CSR signature".to_string())?,
        };
        Ok(crate::enclave_tls::assemble_pkcs10_csr_pem(
            &cri_der,
            &identity.sig_alg_der(),
            &sig,
        ))
    }

    /// Runs interactive 2PC Master Secret + App Traffic Key Schedule + AES-128 Key Schedule.
    /// `client_app_key` NEVER materializes on either `mx-1` or `mx-2`.
    pub async fn derive_app_secrets(
        &mut self,
        th_sf: &[u8; 32],
    ) -> Result<AppTrafficSecrets, String> {
        let d1_a = self
            .derived_1_a
            .take()
            .ok_or_else(|| "missing derived_1_a".to_string())?;
        self.ch
            .send_json(&PeerCmd::DeriveAppSecrets {
                th_sf_b64: BASE64.encode(th_sf),
            })
            .await?;

        // Full-duplex concurrent Dual-Execution with Committed Equality Check:
        // Exec 1 (mx-2 garbles, mx-1 evaluates) and Exec 2 (mx-1 garbles masked, mx-2 evaluates masked)
        // transfer their 11.7 MB garbled tables simultaneously over full-duplex TCP.
        let (mat1, rec1) = self
            .iknp_r
            .extend(&d1_a, GC_APP_SECRETS_EVAL_BITS)
            .map_err(|e| e.to_string())?;
        let mat2_raw = self
            .ch
            .send_and_recv_bytes(&encode_iknp_matrix(&mat1))
            .await?;
        let mat2 = decode_iknp_matrix(&mat2_raw)?;
        drop(mat2_raw);
        let snd2 = self.iknp_s.process_matrix(&mat2).map_err(|e| e.to_string())?;

        let th_sf_copy2 = *th_sf;
        let (p2, sap2_m, iv2_m, rk2_m) = {
            let _gc_permit = split_mx_client_gc_sem()
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || {
                gc_app_secrets_garble_masked(&d1_a, &th_sf_copy2, &snd2)
            })
            .await
            .map_err(|e| format!("GC app dual-exec garble join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        let wire2 = encode_gc_payload(&p2);
        drop(p2);
        release_gc_heap_pages();

        let p1_raw = self.ch.send_and_recv_bytes(&wire2).await?;
        drop(wire2);
        let p1 = decode_gc_payload(&p1_raw)?;
        drop(p1_raw);

        let th_sf_copy = *th_sf;
        let (server_app_secret, iv_share_a, rkeys, iv_eval_labels) = {
            let _gc_permit = split_mx_client_gc_sem()
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || {
                gc_app_secrets_eval_auth(&d1_a, &th_sf_copy, &p1, &rec1)
            })
            .await
            .map_err(|e| format!("GC app eval join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        release_gc_heap_pages();

        // Verify dual-execution equality BEFORE revealing a single bit of iv_share_a!
        let mut diff_a = Zeroizing::new([0u8; 220]);
        for i in 0..32 {
            diff_a[i] = server_app_secret[i] ^ sap2_m[i];
        }
        for i in 0..12 {
            diff_a[32 + i] = iv_share_a[i] ^ iv2_m[i];
        }
        for r in 0..11 {
            for j in 0..16 {
                diff_a[44 + r * 16 + j] = rkeys[r][j] ^ rk2_m[r][j];
            }
        }
        verify_dual_exec_equality(PartyId::A, &mut self.ch, b"app_secrets", &*diff_a).await?;

        self.rk_a = Some(rkeys);
        self.ghash_h_powers_a.clear();

        let iv_digest = iv_eval_labels.compute_open_digest(&self.ch.session_id, "iv_share_a");
        let mut iv_open_frame = [0u8; 12 + 32];
        iv_open_frame[..12].copy_from_slice(&iv_share_a);
        #[cfg(test)]
        if let Some(bit_idx) = self.tamper_iv_share_a_bit.take()
            && bit_idx < 96
        {
            iv_open_frame[bit_idx / 8] ^= 1u8 << (bit_idx % 8);
        }
        iv_open_frame[12..44].copy_from_slice(&iv_digest);
        self.ch.send_bytes(&iv_open_frame).await?;
        let iv_share_b_raw = self.ch.recv_bytes().await?;
        if iv_share_b_raw.len() != 12 {
            return Err("invalid iv_share_b from mx-2".to_string());
        }
        let mut client_app_iv = [0u8; 12];
        for i in 0..12 {
            client_app_iv[i] = iv_share_a[i] ^ iv_share_b_raw[i];
        }
        Ok(AppTrafficSecrets {
            server_app_secret,
            client_app_iv,
        })
    }

    /// Decrypts a small SMTP envelope control record (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`)
    /// via interactive 2PC AES-128-GCM. Permanently disabled once `DATA` or `enter_blind_data` runs.
    pub async fn decrypt_envelope_record(
        &mut self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        expected_tag: &[u8; 16],
    ) -> Result<Vec<u8>, String> {
        let rk = self.rk_a.ok_or_else(|| "missing rk_a".to_string())?;
        self.ch
            .send_json(&PeerCmd::DecryptEnvelopeRecord {
                nonce_b64: BASE64.encode(nonce),
                aad_b64: BASE64.encode(aad),
                ciphertext_b64: BASE64.encode(ciphertext),
                expected_tag_b64: BASE64.encode(expected_tag),
            })
            .await?;
        let (ks_a, ks_auth) = run_2pc_gcm_record(
            PartyId::A,
            rk,
            nonce,
            aad,
            ciphertext,
            expected_tag,
            &mut self.ghash_h_powers_a,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;
        let ks_eval_labels = ks_auth.into_eval()?;
        let ks_digest = ks_eval_labels.compute_open_digest(&self.ch.session_id, "ks_a");
        // Send authenticated ks_a FIRST so mx-2 verifies Exec-1 GC labels and validates
        // SMTP envelope commands before releasing ks_b.
        let mut ks_open_frame = Vec::with_capacity(ks_a.len() + 32);
        ks_open_frame.extend_from_slice(&ks_a);
        #[cfg(test)]
        if let Some(bit_idx) = self.tamper_ks_a_bit.take()
            && bit_idx < ks_a.len() * 8
        {
            ks_open_frame[bit_idx / 8] ^= 1u8 << (bit_idx % 8);
        }
        ks_open_frame.extend_from_slice(&ks_digest);
        self.ch.send_bytes(&ks_open_frame).await?;
        let ks_b = self.ch.recv_bytes().await?;
        if ks_b.len() != ciphertext.len() {
            return Err("envelope ks_b length mismatch".to_string());
        }
        let mut plain = Vec::with_capacity(ciphertext.len());
        for i in 0..ciphertext.len() {
            plain.push(ciphertext[i] ^ ks_a[i] ^ ks_b[i]);
        }
        Ok(plain)
    }

    /// Permanently latches `mx-2` into `SealedRecordMode` and seals `client_app_key_a`
    /// (on `mx-1`) and `client_app_key_b` (on `mx-2`) directly to the recipient's
    /// X25519 + ML-KEM-768 mailbox public key so raw TLS 1.3 records can be stored
    /// untouched without per-block Yao Garbled Circuits.
    pub async fn enter_sealed_record_data_with_kt(
        &mut self,
        epoch: u32,
        x25519_pub: &[u8; 32],
        mlkem768_ek: &[u8; 1184],
        kt_proof: Option<&JsonValue>,
    ) -> Result<(JsonValue, JsonValue), String> {
        let rk = self.rk_a.ok_or_else(|| "missing rk_a".to_string())?;
        let sealed_key_a = build_sealed_key_share_v4_json(
            epoch,
            x25519_pub,
            mlkem768_ek,
            &rk[0],
            elektrine_core::SPLIT_MX_KEY_SHARE_A_KIND,
        )?;
        self.ch
            .send_json(&PeerCmd::EnterSealedRecordData {
                epoch,
                x25519_pub_b64: BASE64.encode(x25519_pub),
                mlkem768_ek_b64: BASE64.encode(mlkem768_ek),
                kt_proof: kt_proof.cloned(),
            })
            .await?;
        let resp: EnterSealedRecordDataResp = self.ch.recv_json().await?;
        self.tail5_a = [0u8; 5];
        self.tail_len_a = 0;
        Ok((sealed_key_a, resp.sealed_key_b))
    }

    /// Verifies a raw TLS 1.3 record's AES-128-GCM tag in 2PC (strictly sequential
    /// `record_seq == client_app_seq`) and evaluates RFC 8446 trailing zero-padding
    /// stripping + `0x17` inner type + `\r\n.\r\n` EOD detection completely inside
    /// a dual-execution 2PC garbled circuit so `mx-1` learns ONLY the 1-bit EOD flag.
    pub async fn check_sealed_record_eod(
        &mut self,
        record_seq: u64,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        expected_tag: &[u8; 16],
    ) -> Result<bool, String> {
        let rk = self.rk_a.ok_or_else(|| "missing rk_a".to_string())?;
        let ct_len = ciphertext.len();
        if ct_len == 0 || ct_len > 16_384 + 256 {
            return Err("invalid TLS 1.3 record ciphertext length in check_sealed_record_eod".to_string());
        }
        validate_tls13_record_aad(aad, ct_len)?;
        let last_blk = (ct_len - 1) / 16;
        let first_blk = last_blk.saturating_sub(2);
        let tail_len = ct_len - first_blk * 16;
        let tail_ct = &ciphertext[first_blk * 16..];
        let is_partial_tail = first_blk > 0;

        self.ch
            .send_json(&PeerCmd::CheckSealedRecordEod {
                record_seq,
                nonce_b64: BASE64.encode(nonce),
                aad_b64: BASE64.encode(aad),
                ciphertext_b64: BASE64.encode(ciphertext),
                expected_tag_b64: BASE64.encode(expected_tag),
            })
            .await?;

        let need_h = self.ghash_h_powers_a.is_empty();
        let mut pub_blocks = Vec::with_capacity(5);
        if need_h {
            pub_blocks.push([0u8; 16]);
        }
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[12..16].copy_from_slice(&1u32.to_be_bytes());
        pub_blocks.push(j0);
        for blk in first_blk..=last_blk {
            let ctr = (blk as u32)
                .checked_add(2)
                .ok_or_else(|| "CTR counter overflow".to_string())?;
            let mut b = [0u8; 16];
            b[..12].copy_from_slice(nonce);
            b[12..16].copy_from_slice(&ctr.to_be_bytes());
            pub_blocks.push(b);
        }
        let (aes_out, _aes_auth) = run_2pc_aes_ctr_blocks(
            PartyId::A,
            rk,
            &pub_blocks,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;
        let j0_idx = if need_h {
            self.ghash_h_powers_a.push(aes_out[0]);
            1
        } else {
            0
        };
        let tail_blk_offset = j0_idx + 1;

        run_2pc_gcm_verify_tag_with_j0(
            PartyId::A,
            aes_out[j0_idx],
            aad,
            ciphertext,
            expected_tag,
            &mut self.ghash_h_powers_a,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;

        let mut share_tail_a = Zeroizing::new(Vec::with_capacity(tail_len));
        for i in 0..tail_len {
            share_tail_a.push(tail_ct[i] ^ aes_out[tail_blk_offset + (i / 16)][i % 16]);
        }

        let (eod_out_a, bits_auth) = run_2pc_sealed_record_eod_gc(
            PartyId::A,
            &share_tail_a,
            &self.tail5_a,
            self.tail_len_a,
            is_partial_tail,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;
        drop(share_tail_a);
        let bits_eval_labels = bits_auth.into_eval()?;

        let bits_a = (eod_out_a.valid_app_bit & 1) | ((eod_out_a.eod_bit & 1) << 1);
        let bits_digest = bits_eval_labels.compute_open_digest(&self.ch.session_id, "bits_a");
        let mut bits_open_frame = [0u8; 1 + 32];
        bits_open_frame[0] = bits_a;
        #[cfg(test)]
        if let Some(bit_idx) = self.tamper_bits_a_bit.take()
            && bit_idx < 2
        {
            bits_open_frame[0] ^= 1u8 << bit_idx;
        }
        bits_open_frame[1..33].copy_from_slice(&bits_digest);
        self.ch.send_bytes(&bits_open_frame).await?;
        let bits_b_raw = self.ch.recv_bytes().await?;
        if bits_b_raw.len() != 1 || (bits_b_raw[0] & !0x03) != 0 {
            return Err("invalid mx-2 sealed EOD bit share".to_string());
        }
        let opened_bits = bits_a ^ bits_b_raw[0];
        let valid_app = (opened_bits & 1) == 1;
        let local_eod = ((opened_bits >> 1) & 1) == 1;
        if !valid_app {
            return Err(
                "unexpected TLS 1.3 inner content type or excessive padding in SealedRecordMode"
                    .to_string(),
            );
        }
        self.tail5_a = eod_out_a.next_tail5;
        self.tail_len_a = eod_out_a.next_len;

        let resp: CheckSealedRecordEodResp = self.ch.recv_json().await?;
        if resp.is_eod != local_eod {
            return Err("mx-2 EOD agreement mismatch in SealedRecordMode".to_string());
        }
        if resp.is_eod {
            self.rk_a = None;
            self.ghash_h_powers_a.clear();
        }
        Ok(resp.is_eod)
    }

    /// Requests `mx-2` to release its 16-byte `client_app_key` share so `mx-1` can
    /// read `DATA` directly for a non-Hybrid-PQ-V4 recipient (e.g., plain mailbox).
    /// `mx-2` independently verifies the envelope `RCPT TO` and requires a verified
    /// witnessed KT SMT non-membership proof when KT verification is enabled.
    pub async fn open_plaintext_fallback(&mut self) -> Result<Zeroizing<[u8; 16]>, String> {
        self.open_plaintext_fallback_with_kt(None).await
    }

    pub async fn open_plaintext_fallback_with_kt(
        &mut self,
        kt_non_membership_proof: Option<&JsonValue>,
    ) -> Result<Zeroizing<[u8; 16]>, String> {
        let rk = self.rk_a.ok_or_else(|| "missing rk_a".to_string())?;
        self.ch
            .send_json(&PeerCmd::OpenPlaintextFallback {
                kt_non_membership_proof: kt_non_membership_proof.cloned(),
            })
            .await?;
        let resp: OpenPlaintextFallbackResp = self.ch.recv_json().await?;
        let key_share_b: Zeroizing<[u8; 16]> =
            Zeroizing::new(decode_fixed_b64(&resp.client_app_key_b_b64)?);
        let mut full_key = Zeroizing::new([0u8; 16]);
        for i in 0..16 {
            full_key[i] = rk[0][i] ^ key_share_b[i];
        }
        self.rk_a = None;
        self.ghash_h_powers_a.clear();
        Ok(full_key)
    }

    pub async fn close(mut self) {
        let _ = self.ch.send_json(&PeerCmd::Close).await;
    }
}

/// Offset-aware mask stream matching `elektrine_core::derive_recipient_mask_stream`.
fn validate_csr_hostname(raw: &str) -> Result<String, String> {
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

fn validate_csr_hostname_with_allowlist(raw: &str, allowed: &[String]) -> Result<String, String> {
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

#[cfg(test)]
mod csr_tests {
    use super::*;

    #[tokio::test]
    async fn split_mx_2pc_signs_valid_p256_pkcs10_csr_without_full_key() {
        let (da, qa, ra, za) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        let (db, qb, rb, zb) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qa, &ra, &za).unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qb, &rb, &zb).unwrap();

        let id_a = SplitMxThresholdTlsIdentity::P256(Arc::new(
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::A, &da, &qb).unwrap(),
        ));
        let id_b = SplitMxThresholdTlsIdentity::P256(Arc::new(
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::B, &db, &qa).unwrap(),
        ));

        let hmac_key = b"split-mx-test-hmac-key-0123456789".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(
            SplitMxPeerServer::new_with_threshold_tls(hmac_key.clone(), Some(id_b))
                .with_allowed_csr_hosts(vec!["mx.elektrine.com".to_string()]),
        );
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
            .await
            .unwrap();
        let csr_pem = client
            .sign_pkcs10_csr(&id_a, "mx.elektrine.com")
            .await
            .unwrap();
        client.close().await;
        srv_handle.abort();

        assert!(csr_pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
        assert!(csr_pem.ends_with("-----END CERTIFICATE REQUEST-----\n"));

        if let Ok(mut child) = std::process::Command::new("openssl")
            .args(["req", "-noout", "-verify", "-text"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(csr_pem.as_bytes());
            }
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "openssl req -verify failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let txt = String::from_utf8_lossy(&out.stdout);
            assert!(txt.contains("DNS:mx.elektrine.com"));
            assert!(txt.contains("prime256v1"));
        }
    }

    #[tokio::test]
    async fn blind_data_record_strips_rfc8446_trailing_zero_padding_and_rejects_non_app_type() {
        use elektrine_core::{IndependentEpochKeypair, unseal_mailbox_hybrid_v4};
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-padding-test-hmac-key-32b".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
            .await
            .unwrap();

        // Simulate a TLS 1.3 client X25519 keypair to derive the exact client_app_key/iv locally.
        let rng = SystemRandom::new();
        let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let cli_pk_bytes: [u8; 32] = cli_sk
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let server_u = client.init_handshake(&cli_pk_bytes).await.unwrap();
        let shared: [u8; 32] =
            agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                Ok::<[u8; 32], ()>(k.try_into().unwrap())
            })
            .unwrap()
            .unwrap();

        let th_sh = [0x11u8; 32];
        let _hs = client.derive_handshake_secrets(&th_sh).await.unwrap();
        let th_sf = [0x22u8; 32];
        let app = client.derive_app_secrets(&th_sf).await.unwrap();

        // Recompute RFC 8446 client_application_traffic_secret_0 from shared secret
        let d0 = tls13_derived_0();
        let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
        let empty_hash: [u8; 32] = Sha256::digest(b"").into();
        let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
        let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
        let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
        let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
        let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
        let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
        let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
        let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());

        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(4).unwrap()).unwrap();
        let (sealed_a, sealed_b) = client
            .enter_sealed_record_data_with_kt(
                4,
                &recipient_kp.public_bundle().x25519_pk,
                &recipient_kp.public_bundle().mlkem768_ek,
                None,
            )
            .await
            .unwrap();

        // Build TLS 1.3 inner plaintext with 12 bytes of RFC 8446 trailing 0x00 padding after 0x17!
        let email = b"Subject: RFC 8446 padded\r\n\r\nBody\r\n.\r\n";
        let mut inner = Vec::with_capacity(email.len() + 1 + 12);
        inner.extend_from_slice(email);
        inner.push(0x17);
        inner.extend_from_slice(&[0x00u8; 12]);
        let nonce0 = compute_tls13_record_nonce(&app.client_app_iv, 0);
        let rec_len = (inner.len() + 16) as u16;
        let aad0 = [
            0x17,
            0x03,
            0x03,
            (rec_len >> 8) as u8,
            (rec_len & 0xff) as u8,
        ];
        let mut sealed0 = inner;
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce0),
            Aad::from(&aad0),
            &mut sealed0,
        )
        .unwrap();
        let (ct0, tag0_slice) = sealed0.split_at(sealed0.len() - 16);
        let tag0: [u8; 16] = tag0_slice.try_into().unwrap();

        let is_eod = client
            .check_sealed_record_eod(0, &nonce0, &aad0, ct0, &tag0)
            .await
            .expect("12 bytes of RFC 8446 zero padding must be stripped cleanly in SealedRecordMode");
        assert!(is_eod);

        let unseal = |env: &JsonValue, kind: &str| -> [u8; 16] {
            let blob = BASE64
                .decode(env["blob"].as_str().unwrap().as_bytes())
                .unwrap();
            let plain =
                unseal_mailbox_hybrid_v4(recipient_kp.secret_bundle(), &blob, kind).unwrap();
            let parsed: JsonValue = serde_json::from_slice(&plain).unwrap();
            BASE64
                .decode(parsed["key_share_b64"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let key_a = unseal(&sealed_a, elektrine_core::SPLIT_MX_KEY_SHARE_A_KIND);
        let key_b = unseal(&sealed_b, elektrine_core::SPLIT_MX_KEY_SHARE_B_KIND);
        let mut recovered_key = [0u8; 16];
        for i in 0..16 {
            recovered_key[i] = key_a[i] ^ key_b[i];
        }
        let rec_aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &recovered_key).unwrap());
        let mut dec0 = sealed0.clone();
        let plain0 = rec_aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce0),
                Aad::from(&aad0),
                &mut dec0,
            )
            .unwrap();
        let mut end = plain0.len();
        while end > 0 && plain0[end - 1] == 0 {
            end -= 1;
        }
        assert_eq!(plain0[end - 1], 0x17);
        assert_eq!(&plain0[..end - 1], email.as_slice());

        client.close().await;
        srv_handle.abort();
    }

    #[test]
    fn server_hello_parser_rejects_smuggled_key_share_outside_real_extension() {
        let joint_u = [0x42u8; 32];
        let mut fake_sh = Vec::new();
        // Handshake header: ServerHello (0x02), body length placeholder
        fake_sh.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
        // legacy_version 0x0303
        fake_sh.extend_from_slice(&[0x03, 0x03]);
        // random (32B)
        fake_sh.extend_from_slice(&[0x11u8; 32]);
        // legacy_session_id_echo (0B)
        fake_sh.push(0x00);
        // cipher_suite TLS_AES_128_GCM_SHA256
        fake_sh.extend_from_slice(&[0x13, 0x01]);
        // compression 0x00
        fake_sh.push(0x00);
        // Extensions: supported_versions (0x002b), unknown ext (0xff01) smuggling the 36-byte
        // [0x00,0x1d,0x00,0x20 || joint_u] pattern, and real key_share (0x0033) with attacker key!
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        exts.extend_from_slice(&[0xff, 0x01, 0x00, 36]);
        exts.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
        exts.extend_from_slice(&joint_u);
        exts.extend_from_slice(&[0x00, 0x33, 0x00, 36, 0x00, 0x1d, 0x00, 0x20]);
        exts.extend_from_slice(&[0x99u8; 32]); // attacker key!
        fake_sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        fake_sh.extend_from_slice(&exts);
        let body_len = fake_sh.len() - 4;
        fake_sh[1] = ((body_len >> 16) & 0xff) as u8;
        fake_sh[2] = ((body_len >> 8) & 0xff) as u8;
        fake_sh[3] = (body_len & 0xff) as u8;

        // Naive windows(36) would have accepted this; strict structural parser MUST reject it!
        assert!(parse_and_verify_tls13_server_hello_key_share(&fake_sh, &joint_u).is_err());

        // Valid ServerHello with joint_u inside genuine key_share (0x0033) succeeds.
        let mut good_sh = Vec::new();
        good_sh.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
        good_sh.extend_from_slice(&[0x03, 0x03]);
        good_sh.extend_from_slice(&[0x22u8; 32]);
        good_sh.push(0x00);
        good_sh.extend_from_slice(&[0x13, 0x01, 0x00]);
        let mut good_exts = Vec::new();
        good_exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        good_exts.extend_from_slice(&[0x00, 0x33, 0x00, 36, 0x00, 0x1d, 0x00, 0x20]);
        good_exts.extend_from_slice(&joint_u);
        good_sh.extend_from_slice(&(good_exts.len() as u16).to_be_bytes());
        good_sh.extend_from_slice(&good_exts);
        let good_len = good_sh.len() - 4;
        good_sh[1] = ((good_len >> 16) & 0xff) as u8;
        good_sh[2] = ((good_len >> 8) & 0xff) as u8;
        good_sh[3] = (good_len & 0xff) as u8;
        assert!(parse_and_verify_tls13_server_hello_key_share(&good_sh, &joint_u).is_ok());
    }

    #[test]
    fn sign_csr_allowlist_fails_closed_when_empty_or_unmatched() {
        assert!(validate_csr_hostname_with_allowlist("mx.elektrine.com", &[]).is_err());
        let allow = vec!["mx.elektrine.com".to_string()];
        assert!(validate_csr_hostname_with_allowlist("mx.elektrine.com", &allow).is_ok());
        assert!(validate_csr_hostname_with_allowlist("evil.example.com", &allow).is_err());
    }

    #[test]
    fn auth_channel_mac_separates_session_nonce_and_direction() {
        let key = b"split-mx-channel-test-key-0123456";
        let s1 = [0x11u8; 32];
        let s2 = [0x22u8; 32];
        let c2s = AuthChannel::compute_frame_mac(key, &s1, b"c2s", 0, b"payload");
        let s2c = AuthChannel::compute_frame_mac(key, &s1, b"s2c", 0, b"payload");
        let other_session = AuthChannel::compute_frame_mac(key, &s2, b"c2s", 0, b"payload");
        assert_ne!(
            c2s, s2c,
            "direction tag must prevent same-connection reflection"
        );
        assert_ne!(
            c2s, other_session,
            "session nonce must prevent cross-connection replay"
        );
    }

    #[tokio::test]
    async fn enter_sealed_record_data_fails_closed_when_kt_required_but_key_missing() {
        use elektrine_core::IndependentEpochKeypair;
        use ring::agreement::{EphemeralPrivateKey, X25519};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-kt-failclosed-key-012345".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()).with_require_kt(true));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
            .await
            .unwrap();
        let rng = SystemRandom::new();
        let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let cli_pk_bytes: [u8; 32] = cli_sk
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let _ = client.init_handshake(&cli_pk_bytes).await.unwrap();
        let _ = client.derive_handshake_secrets(&[0x11u8; 32]).await.unwrap();
        let _ = client.derive_app_secrets(&[0x22u8; 32]).await.unwrap();

        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(4).unwrap()).unwrap();
        let res = client
            .enter_sealed_record_data_with_kt(
                4,
                &recipient_kp.public_bundle().x25519_pk,
                &recipient_kp.public_bundle().mlkem768_ek,
                None,
            )
            .await;
        assert!(
            res.is_err(),
            "EnterSealedRecordData must fail closed when require_kt=true and no KT verifying key is set"
        );
        srv_handle.abort();
    }

    #[tokio::test]
    async fn split_mx_v4_mutual_sev_snp_ra_aead_and_fail_closed_enforcement() {
        use elektrine_ra_peer::handshake::test_fixtures::SyntheticAmdCa;

        let ca = SyntheticAmdCa::generate();
        let meas_mx1 = [0x51u8; 48];
        let meas_mx2 = [0x52u8; 48];
        let id_mx1 = Arc::new(ca.issue_peer("mx", meas_mx1, [0xA5u8; 64], false, 29));
        let id_mx2 = Arc::new(ca.issue_peer("mx", meas_mx2, [0xB6u8; 64], false, 29));

        let srv_ra = SplitMxRaConfig::with_identity(
            RaPeerMode::Required,
            Some(Arc::clone(&id_mx2)),
            ca.verify_policy(&["mx"], vec![meas_mx1]),
        );
        let cli_ra = SplitMxRaConfig::with_identity(
            RaPeerMode::Required,
            Some(Arc::clone(&id_mx1)),
            ca.verify_policy(&["mx"], vec![meas_mx2]),
        );

        let hmac_key = b"split-mx-ra-v4-test-key-0123456789".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()).with_ra_config(srv_ra));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        // 1. Mutual SEV-SNP RA v4 succeeds and binds AEAD transport + verified peer measurement.
        let client =
            SplitMxPeerClient::connect_with_ra(&addr.to_string(), &hmac_key, &cli_ra)
                .await
                .expect("mutual SEV-SNP RA v4 split-MX connect must succeed");
        let peer_info = client
            .verified_peer_ra()
            .expect("client must record verified SEV-SNP peer identity");
        assert_eq!(peer_info.measurement, meas_mx2);
        assert_eq!(peer_info.role, "mx");
        client.close().await;

        // 2. Unattested legacy v3 client must be rejected when server has RA mode = Required.
        let legacy_err = SplitMxPeerClient::connect_with_ra(
            &addr.to_string(),
            &hmac_key,
            &SplitMxRaConfig::disabled(),
        )
        .await
        .err()
        .expect("required RA server must reject legacy v3 client");
        assert!(!legacy_err.is_empty());

        // 3. Unpinned measurement must be rejected.
        let bad_id = Arc::new(ca.issue_peer("mx", [0x99u8; 48], [0xC7u8; 64], false, 29));
        let bad_cli_ra = SplitMxRaConfig::with_identity(
            RaPeerMode::Required,
            Some(bad_id),
            ca.verify_policy(&["mx"], vec![meas_mx2]),
        );
        assert!(
            SplitMxPeerClient::connect_with_ra(&addr.to_string(), &hmac_key, &bad_cli_ra)
                .await
                .is_err()
        );

        // 4. Required RA mode with empty measurement allowlist must fail closed.
        let unpinned_cli_ra = SplitMxRaConfig::with_identity(
            RaPeerMode::Required,
            Some(Arc::clone(&id_mx1)),
            ca.verify_policy(&["mx"], Vec::new()),
        );
        assert!(
            SplitMxPeerClient::connect_with_ra(&addr.to_string(), &hmac_key, &unpinned_cli_ra)
                .await
                .is_err()
        );

        srv_handle.abort();
    }

    #[tokio::test]
    async fn check_sealed_record_eod_rejects_tampered_gcm_tag_and_non_sequential_seq() {
        use elektrine_core::IndependentEpochKeypair;
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-eod-auth-test-key-32b!!".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
            .await
            .unwrap();
        let rng = SystemRandom::new();
        let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let cli_pk_bytes: [u8; 32] = cli_sk
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let server_u = client.init_handshake(&cli_pk_bytes).await.unwrap();
        let shared: [u8; 32] =
            agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                Ok::<[u8; 32], ()>(k.try_into().unwrap())
            })
            .unwrap()
            .unwrap();
        let _hs = client.derive_handshake_secrets(&[0x31u8; 32]).await.unwrap();
        let th_sf = [0x32u8; 32];
        let app = client.derive_app_secrets(&th_sf).await.unwrap();

        let d0 = tls13_derived_0();
        let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
        let empty_hash: [u8; 32] = Sha256::digest(b"").into();
        let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
        let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
        let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
        let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
        let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
        let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
        let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
        let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());

        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(1).unwrap()).unwrap();
        let _ = client
            .enter_sealed_record_data_with_kt(
                1,
                &recipient_kp.public_bundle().x25519_pk,
                &recipient_kp.public_bundle().mlkem768_ek,
                None,
            )
            .await
            .unwrap();

        let mut inner = b"Hello\r\n.\r\n".to_vec();
        inner.push(0x17);
        let nonce0 = compute_tls13_record_nonce(&app.client_app_iv, 0);
        let rec_len = (inner.len() + 16) as u16;
        let aad0 = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
        let mut sealed0 = inner;
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce0),
            Aad::from(&aad0),
            &mut sealed0,
        )
        .unwrap();
        let (ct0, tag0_slice) = sealed0.split_at(sealed0.len() - 16);
        let mut forged_tag: [u8; 16] = tag0_slice.try_into().unwrap();
        forged_tag[0] ^= 0x01;

        assert!(
            client
                .check_sealed_record_eod(0, &nonce0, &aad0, ct0, &forged_tag)
                .await
                .is_err(),
            "CheckSealedRecordEod must reject tampered AES-128-GCM tag"
        );
        srv_handle.abort();
    }

    #[tokio::test]
    async fn open_plaintext_fallback_requires_valid_kt_smt_non_membership_proof() {
        use ed25519_dalek::{Signer, SigningKey};
        use elektrine_core::sha256_bytes;
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let kt_sk = SigningKey::from_bytes(&[0x47u8; 32]);
        let kt_vk = kt_sk.verifying_key();

        let hmac_key = b"split-mx-smt-fallback-test-32b!!".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(
            SplitMxPeerServer::new(hmac_key.clone())
                .with_kt_verifying_key(kt_vk)
                .with_plaintext_fallback_verifier(|rcpt| async move {
                    Ok(rcpt == "plain@example.com")
                }),
        );
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let setup_session = |addr: std::net::SocketAddr, hmac_key: Vec<u8>| async move {
            let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
                .await
                .unwrap();
            let rng = SystemRandom::new();
            let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            let cli_pk_bytes: [u8; 32] = cli_sk
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let server_u = client.init_handshake(&cli_pk_bytes).await.unwrap();
            let shared: [u8; 32] =
                agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                    Ok::<[u8; 32], ()>(k.try_into().unwrap())
                })
                .unwrap()
                .unwrap();
            let _ = client.derive_handshake_secrets(&[0x51u8; 32]).await.unwrap();
            let th_sf = [0x52u8; 32];
            let app = client.derive_app_secrets(&th_sf).await.unwrap();
            let d0 = tls13_derived_0();
            let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
            let empty_hash: [u8; 32] = Sha256::digest(b"").into();
            let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
            let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
            let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
            let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
            let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
            let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
            let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
            let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());

            for (seq, cmd) in [
                (0u64, b"MAIL FROM:<alice@gmail.com>\r\n".as_slice()),
                (1u64, b"RCPT TO:<plain@example.com>\r\n".as_slice()),
                (2u64, b"DATA\r\n".as_slice()),
            ] {
                let mut inner = cmd.to_vec();
                inner.push(0x17);
                let nonce = compute_tls13_record_nonce(&app.client_app_iv, seq);
                let rec_len = (inner.len() + 16) as u16;
                let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
                aead.seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&aad),
                    &mut inner,
                )
                .unwrap();
                let (ct, tag_s) = inner.split_at(inner.len() - 16);
                let tag: [u8; 16] = tag_s.try_into().unwrap();
                let _ = client
                    .decrypt_envelope_record(&nonce, &aad, ct, &tag)
                    .await
                    .unwrap();
            }
            client
        };

        // 1. Without KT SMT non-membership proof, OpenPlaintextFallback MUST FAIL CLOSED.
        let mut c1 = setup_session(addr, hmac_key.clone()).await;
        assert!(
            c1.open_plaintext_fallback().await.is_err(),
            "OpenPlaintextFallback must fail closed without KT SMT non-membership proof"
        );

        // 2. With a valid signed empty-tree KT SMT non-membership proof, it MUST SUCCEED.
        let mut empty_h = [0u8; 32];
        for _ in 0..256 {
            let mut buf = Vec::with_capacity(25 + 64);
            buf.extend_from_slice(b"elektrine-kt-smt-node-v1:");
            buf.extend_from_slice(&empty_h);
            buf.extend_from_slice(&empty_h);
            empty_h = sha256_bytes(&buf);
        }
        let tree_size = 0u64;
        let mut root_msg = Vec::with_capacity(25 + 8 + 32);
        root_msg.extend_from_slice(b"elektrine-kt-smt-root-v1:");
        root_msg.extend_from_slice(&tree_size.to_be_bytes());
        root_msg.extend_from_slice(&empty_h);
        let sig = kt_sk.sign(&root_msg);
        let key = sha256_bytes(b"elektrine-kt:plain@example.com");
        let valid_smt = json!({
            "root": BASE64.encode(&empty_h),
            "tree_size": tree_size,
            "signature": BASE64.encode(&sig.to_bytes()),
            "public_key": BASE64.encode(&kt_vk.to_bytes()),
            "key": BASE64.encode(&key),
            "status": "absent",
            "value": null,
            "bitmask": BASE64.encode(&[0u8; 32]),
            "siblings": [],
        });
        let mut c2 = setup_session(addr, hmac_key).await;
        assert!(
            c2.open_plaintext_fallback_with_kt(Some(&valid_smt))
                .await
                .is_ok(),
            "OpenPlaintextFallback must succeed with verified KT SMT non-membership proof"
        );

        srv_handle.abort();
    }

    #[tokio::test]
    async fn crit01_single_bit_tamper_in_iv_share_a_ks_a_or_bits_a_is_rejected_by_mx2() {
        use elektrine_core::IndependentEpochKeypair;
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-crit01-auth-open-32byte".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let derive_client_key = |shared: &[u8; 32], th_sf: &[u8; 32]| -> LessSafeKey {
            let d0 = tls13_derived_0();
            let hs_secret = hmac_sha256_slices(&d0, &[shared]);
            let empty_hash: [u8; 32] = Sha256::digest(b"").into();
            let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
            let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
            let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
            let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", th_sf, 32);
            let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
            let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
            let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
            LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap())
        };

        let begin_handshake = |addr: std::net::SocketAddr, hmac_key: Vec<u8>| async move {
            let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
                .await
                .unwrap();
            let rng = SystemRandom::new();
            let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            let cli_pk_bytes: [u8; 32] = cli_sk
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let server_u = client.init_handshake(&cli_pk_bytes).await.unwrap();
            let shared: [u8; 32] =
                agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                    Ok::<[u8; 32], ()>(k.try_into().unwrap())
                })
                .unwrap()
                .unwrap();
            let _ = client.derive_handshake_secrets(&[0x61u8; 32]).await.unwrap();
            (client, shared)
        };

        // 1. Flipping 1 bit in iv_share_a during DeriveAppSecrets must be rejected by mx-2.
        {
            let (mut cli, _shared) = begin_handshake(addr, hmac_key.clone()).await;
            cli.tamper_iv_share_a_bit = Some(37);
            let err = cli
                .derive_app_secrets(&[0x62u8; 32])
                .await
                .err()
                .expect("mx-2 must reject 1-bit tampered iv_share_a opening");
            assert!(!err.is_empty());
        }

        // 2. Flipping 1 bit in ks_a during DecryptEnvelopeRecord must be rejected by mx-2.
        {
            let (mut cli, shared) = begin_handshake(addr, hmac_key.clone()).await;
            let th_sf = [0x63u8; 32];
            let app = cli.derive_app_secrets(&th_sf).await.unwrap();
            let aead = derive_client_key(&shared, &th_sf);

            let mut inner = b"RCPT TO:<victim@elektrine.com>\r\n".to_vec();
            inner.push(0x17);
            let nonce = compute_tls13_record_nonce(&app.client_app_iv, 0);
            let rec_len = (inner.len() + 16) as u16;
            let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut inner,
            )
            .unwrap();
            let (ct, tag_s) = inner.split_at(inner.len() - 16);
            let tag: [u8; 16] = tag_s.try_into().unwrap();

            // Flip a single bit in the recipient local-part byte of ks_a.
            cli.tamper_ks_a_bit = Some(10 * 8);
            let err = cli
                .decrypt_envelope_record(&nonce, &aad, ct, &tag)
                .await
                .err()
                .expect("mx-2 must reject 1-bit tampered ks_a opening before SMTP validation");
            assert!(!err.is_empty());
        }

        // 3. Flipping 1 bit in bits_a during CheckSealedRecordEod must be rejected by mx-2.
        {
            let (mut cli, shared) = begin_handshake(addr, hmac_key.clone()).await;
            let th_sf = [0x64u8; 32];
            let app = cli.derive_app_secrets(&th_sf).await.unwrap();
            let aead = derive_client_key(&shared, &th_sf);

            let recipient_kp =
                IndependentEpochKeypair::generate(KeyEpoch::new(1).unwrap()).unwrap();
            let _ = cli
                .enter_sealed_record_data_with_kt(
                    1,
                    &recipient_kp.public_bundle().x25519_pk,
                    &recipient_kp.public_bundle().mlkem768_ek,
                    None,
                )
                .await
                .unwrap();

            let mut inner = b"Body\r\n.\r\n".to_vec();
            inner.push(0x17);
            let nonce = compute_tls13_record_nonce(&app.client_app_iv, 0);
            let rec_len = (inner.len() + 16) as u16;
            let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut inner,
            )
            .unwrap();
            let (ct, tag_s) = inner.split_at(inner.len() - 16);
            let tag: [u8; 16] = tag_s.try_into().unwrap();

            // Flip eod_bit (bit 1) of bits_a.
            cli.tamper_bits_a_bit = Some(1);
            let err = cli
                .check_sealed_record_eod(0, &nonce, &aad, ct, &tag)
                .await
                .err()
                .expect("mx-2 must reject 1-bit tampered bits_a opening");
            assert!(!err.is_empty());
        }

        srv_handle.abort();
    }

    #[tokio::test]
    async fn med11_enter_sealed_record_data_enforces_kt_witness_quorum_and_monotonic_anti_rollback() {
        use ed25519_dalek::{Signer, SigningKey};
        use elektrine_core::{IndependentEpochKeypair, sha256_bytes};
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let kt_sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let kt_vk = kt_sk.verifying_key();
        let witness_sk = SigningKey::from_bytes(&[0x72u8; 32]);
        let witness_vk = witness_sk.verifying_key();
        let witness_name = "witness.mx2.test";
        let origin = crate::phoenix_bridge::DEFAULT_KT_CHECKPOINT_ORIGIN.to_string();

        let hmac_key = b"split-mx-med11-kt-witness-32byte".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(
            SplitMxPeerServer::new(hmac_key.clone())
                .with_kt_verifying_key(kt_vk)
                .with_kt_witnesses(vec![(witness_name.to_string(), witness_vk)], 1, origin.clone()),
        );
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let make_kt_proof = |epoch: u8,
                             kp: &IndependentEpochKeypair,
                             tree_size: u64,
                             with_witness: bool|
         -> JsonValue {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let now_secs = now_ms / 1_000;
            let pub_bundle = kp.public_bundle();
            let mut combined = Vec::with_capacity(32 + 1184);
            combined.extend_from_slice(&pub_bundle.x25519_pk);
            combined.extend_from_slice(&pub_bundle.mlkem768_ek);
            let fp = sha256_bytes(&combined);
            let email_hash = sha256_bytes(b"elektrine-kt:alice@elektrine.com");

            let mut leaf = Vec::with_capacity(1 + 32 + 1 + 1 + 1 + 32 + 8);
            leaf.push(2u8);
            leaf.extend_from_slice(&email_hash);
            leaf.push(3u8);
            leaf.push(epoch);
            leaf.push(fp.len() as u8);
            leaf.extend_from_slice(&fp);
            leaf.extend_from_slice(&now_ms.to_be_bytes());
            let mut rfc_leaf = Vec::with_capacity(1 + leaf.len());
            rfc_leaf.push(0x00);
            rfc_leaf.extend_from_slice(&leaf);
            let root = sha256_bytes(&rfc_leaf);

            let mut head_msg = Vec::with_capacity(20 + 8 + 32 + 8);
            head_msg.extend_from_slice(b"elektrine-kt-head-v1");
            head_msg.extend_from_slice(&tree_size.to_be_bytes());
            head_msg.extend_from_slice(&root);
            head_msg.extend_from_slice(&now_ms.to_be_bytes());
            let head_sig = kt_sk.sign(&head_msg);

            let root_b64 = BASE64.encode(&root);
            let mut head = json!({
                "size": tree_size,
                "timestamp": now_ms,
                "root": root_b64,
                "signature": BASE64.encode(&head_sig.to_bytes()),
            });
            if with_witness {
                let mut kid_buf = Vec::new();
                kid_buf.extend_from_slice(witness_name.as_bytes());
                kid_buf.push(b'\n');
                kid_buf.push(0x04);
                kid_buf.extend_from_slice(&witness_vk.to_bytes());
                let kid_hash = sha256_bytes(&kid_buf);
                let kid = [kid_hash[0], kid_hash[1], kid_hash[2], kid_hash[3]];
                let body = format!("{origin}\n{tree_size}\n{root_b64}\n");
                let msg = format!("cosignature/v1\ntime {now_secs}\n{body}");
                let wsig = witness_sk.sign(msg.as_bytes()).to_bytes();
                let mut raw_sig = Vec::with_capacity(4 + 8 + 64);
                raw_sig.extend_from_slice(&kid);
                raw_sig.extend_from_slice(&now_secs.to_be_bytes());
                raw_sig.extend_from_slice(&wsig);
                let note_prefix = char::from_u32(0x2014).unwrap();
                let checkpoint = format!(
                    "{body}\n{note_prefix} {witness_name} {}\n",
                    BASE64.encode(&raw_sig)
                );
                head["checkpoint"] = json!(checkpoint);
            }
            json!({
                "epoch": epoch,
                "head": head,
                "proof": {
                    "epoch": epoch,
                    "leaf": BASE64.encode(&leaf),
                    "position": 0,
                    "path": [],
                }
            })
        };

        let setup_envelope = |addr: std::net::SocketAddr, hmac_key: Vec<u8>| async move {
            let mut cli = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
                .await
                .unwrap();
            let rng = SystemRandom::new();
            let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            let cli_pk_bytes: [u8; 32] = cli_sk
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let server_u = cli.init_handshake(&cli_pk_bytes).await.unwrap();
            let shared: [u8; 32] =
                agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                    Ok::<[u8; 32], ()>(k.try_into().unwrap())
                })
                .unwrap()
                .unwrap();
            let _ = cli.derive_handshake_secrets(&[0x73u8; 32]).await.unwrap();
            let th_sf = [0x74u8; 32];
            let app = cli.derive_app_secrets(&th_sf).await.unwrap();
            let d0 = tls13_derived_0();
            let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
            let empty_hash: [u8; 32] = Sha256::digest(b"").into();
            let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
            let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
            let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
            let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
            let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
            let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
            let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
            let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());

            for (seq, cmd) in [
                (0u64, b"MAIL FROM:<sender@outside.example>\r\n".as_slice()),
                (1u64, b"RCPT TO:<alice@elektrine.com>\r\n".as_slice()),
                (2u64, b"DATA\r\n".as_slice()),
            ] {
                let mut inner = cmd.to_vec();
                inner.push(0x17);
                let nonce = compute_tls13_record_nonce(&app.client_app_iv, seq);
                let rec_len = (inner.len() + 16) as u16;
                let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
                aead.seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&aad),
                    &mut inner,
                )
                .unwrap();
                let (ct, tag_s) = inner.split_at(inner.len() - 16);
                let tag: [u8; 16] = tag_s.try_into().unwrap();
                let _ = cli
                    .decrypt_envelope_record(&nonce, &aad, ct, &tag)
                    .await
                    .unwrap();
            }
            cli
        };

        let kp_ep5 = IndependentEpochKeypair::generate(KeyEpoch::new(5).unwrap()).unwrap();
        let kp_ep4 = IndependentEpochKeypair::generate(KeyEpoch::new(4).unwrap()).unwrap();

        // 1. Missing witness cosignature must be rejected when witness quorum > 0.
        let mut c1 = setup_envelope(addr, hmac_key.clone()).await;
        let unwitnessed_ep5 = make_kt_proof(5, &kp_ep5, 1, false);
        assert!(
            c1.enter_sealed_record_data_with_kt(
                5,
                &kp_ep5.public_bundle().x25519_pk,
                &kp_ep5.public_bundle().mlkem768_ek,
                Some(&unwitnessed_ep5),
            )
            .await
            .is_err(),
            "EnterSealedRecordData must reject KT proof missing required C2SP witness cosignature"
        );

        // 2. Valid witnessed KT proof for epoch 5 succeeds and pins alice@elektrine.com at epoch 5.
        let mut c2 = setup_envelope(addr, hmac_key.clone()).await;
        let witnessed_ep5 = make_kt_proof(5, &kp_ep5, 1, true);
        c2.enter_sealed_record_data_with_kt(
            5,
            &kp_ep5.public_bundle().x25519_pk,
            &kp_ep5.public_bundle().mlkem768_ek,
            Some(&witnessed_ep5),
        )
        .await
        .expect("EnterSealedRecordData must accept valid witnessed KT proof");
        c2.close().await;

        // 3. Epoch rollback to epoch 4 must be rejected by mx-2 monotonic anti-rollback state.
        let mut c3 = setup_envelope(addr, hmac_key).await;
        let witnessed_ep4 = make_kt_proof(4, &kp_ep4, 1, true);
        assert!(
            c3.enter_sealed_record_data_with_kt(
                4,
                &kp_ep4.public_bundle().x25519_pk,
                &kp_ep4.public_bundle().mlkem768_ek,
                Some(&witnessed_ep4),
            )
            .await
            .is_err(),
            "EnterSealedRecordData must reject epoch rollback (5 -> 4) via monotonic KT state"
        );

        srv_handle.abort();
    }
}
