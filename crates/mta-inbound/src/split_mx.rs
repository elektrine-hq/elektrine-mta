//! Real interactive two-party 2PC-TLS Split-MX WireGuard peer protocol.
//!
//! `mx-1` (`SplitMxPeerClient`, facing port 25) and `mx-2` (`SplitMxPeerServer`,
//! on a separate provider over WireGuard) jointly execute:
//! 1. Dealerless Chou-Orlandi base OT + bi-directional IKNP OT extension.
//! 2. 2PC RFC 7748 X25519 + 2PC A2B mod (2^255 - 19) + 2PC SHA-256 TLS 1.3 HKDF.
//! 3. 2PC AES-128-GCM (40-round batched GMW CTR + O(log m) interactive GHASH).
//! 4. One-way `Envelope -> BlindDataMode` ratchet on `mx-2` so once SMTP `DATA`
//!    begins, `mx-2` cryptographically refuses to open any plaintext bytes and
//!    outputs only one-time-pad masked shares sealed to the recipient's PQ key.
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
    BODY_BLOB_LEN, BaseOtSender, BoolTripleCursor, Fe25519, FrostKeyShare, FrostSignatureShare,
    FrostSigningCommitment, GC_AES_BLOCKS_EVAL_BITS, GC_APP_SECRETS_EVAL_BITS, GC_EOD_EVAL_BITS,
    GC_HANDSHAKE_EVAL_BITS, GcPayload, Gf128TripleCursor, GmwAes128Blocks, GmwGhashTag,
    IKNP_KAPPA, IknpExtMatrix, IknpReceiver, IknpSender, KeyEpoch, P256Scalar,
    P256ThresholdKeyShare, P256ThresholdNonce, PartyId, SplitMxX25519Share,
    assemble_bool_beaver_triples, assemble_gf128_beaver_triples, base_ot_receiver_respond,
    build_tls13_hkdf_expand_payload, build_tls13_server_cert_verify_preimage,
    commit_p256_nonce_point, derive_recipient_mask_stream, finalize_p256_threshold_signature,
    frost_aggregate, frost_commit, frost_sign_share, gc_aes128_blocks_eval,
    gc_aes128_blocks_garble, gc_app_secrets_eval, gc_app_secrets_garble, gc_eod_eval,
    gc_eod_garble, gc_handshake_eval, gc_handshake_garble, gf128_pack_choice_bits,
    hmac_sha256_slices, mta_p256_pack_choice_bits, mta_pack_choice_bits, ot_bool_cross_receiver,
    ot_bool_cross_sender, ot_gf128_cross_receiver, ot_gf128_cross_sender, ot_mta_mod_p_receiver,
    ot_mta_mod_p_sender, ot_mta_p256_receiver, ot_mta_p256_sender, seal_mailbox_hybrid_v4_blob,
    x25519_combine_mta_to_num_den, zeroize_with_fence,
};
use rustls::SignatureScheme;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use zeroize::Zeroizing;

const MAX_RPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const SPLIT_MX_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Use 1-RTT Half-Gates Yao GC for AES-128-CTR records up to 32 blocks (<= 512 bytes,
/// covering all SMTP envelope records and small DATA chunks); larger DATA records use
/// bandwidth-optimal GMW to avoid multi-megabyte garbled tables per 16KB record.
const GC_MAX_AES_BLOCKS: usize = 32;
const MAX_ENVELOPE_RECORD_BYTES: usize = 2048;
const MAX_ENVELOPE_TOTAL_BYTES: usize = 4096;
const MAX_ENVELOPE_RECORDS: usize = 16;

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
            return Err("threshold TLS cert leaf SPKI does not match 2-of-2 group public key".to_string());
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
            Some(certs) if !certs.is_empty() => {
                Some(Arc::new(SplitMxThresholdCertBundle::new(certs, identity.clone())?))
            }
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
        let bundle = Arc::new(SplitMxThresholdCertBundle::new(certs, self.identity.clone())?);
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
        let hmac_key = Zeroizing::new(env::var("SPLIT_MX_HMAC_KEY").ok()?.trim().as_bytes().to_vec());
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
                            Some(PathBuf::from("/run/elektrine/mta-state/split-mx-fullchain.pem"))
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
        Some(Self {
            enabled,
            role,
            peer_addr,
            listen_addr,
            hmac_key,
            threshold_tls,
            threshold_cert_bundle,
            threshold_cert_store,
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

/// Output of one blind 2PC DATA record decryption on `mx-1`.
pub struct BlindDataRecordOutput {
    /// `Plaintext ^ mask_a ^ mask_b` (inner TLS content type already stripped).
    pub double_masked_payload: Vec<u8>,
    /// True iff the 1-bit 2PC detector saw `\r\n.\r\n` at the end of the stream.
    pub is_eod: bool,
}

// ----------------------------------------------------------------------------
// Authenticated Replay-Protected Binary Wire Transport
// ----------------------------------------------------------------------------

struct AuthChannel {
    stream: TcpStream,
    hmac_key: Zeroizing<Vec<u8>>,
    send_seq: u64,
    recv_seq: u64,
}

impl AuthChannel {
    fn new(stream: TcpStream, hmac_key: Vec<u8>) -> Self {
        let _ = stream.set_nodelay(true);
        Self {
            stream,
            hmac_key: Zeroizing::new(hmac_key),
            send_seq: 0,
            recv_seq: 0,
        }
    }

    async fn send_bytes(&mut self, payload: &[u8]) -> Result<(), String> {
        if payload.len() > MAX_RPC_FRAME_BYTES {
            return Err("split-MX frame exceeds size limit".to_string());
        }
        let seq = self.send_seq;
        self.send_seq = self.send_seq.wrapping_add(1);
        let seq_bytes = seq.to_be_bytes();
        let mac = hmac_sha256_slices(
            &self.hmac_key,
            &[b"elektrine-split-mx-wire-v2\0", &seq_bytes, payload],
        );
        let len = (payload.len() as u32).to_be_bytes();
        let mut frame = Vec::with_capacity(4 + 32 + payload.len());
        frame.extend_from_slice(&len);
        frame.extend_from_slice(&mac);
        frame.extend_from_slice(payload);
        timeout(SPLIT_MX_IO_TIMEOUT, self.stream.write_all(&frame))
            .await
            .map_err(|_| "split-MX write timeout".to_string())?
            .map_err(|e| format!("split-MX write failed: {e}"))?;
        Ok(())
    }

    async fn recv_bytes(&mut self) -> Result<Vec<u8>, String> {
        let mut hdr = [0u8; 36];
        timeout(SPLIT_MX_IO_TIMEOUT, self.stream.read_exact(&mut hdr))
            .await
            .map_err(|_| "split-MX read timeout".to_string())?
            .map_err(|e| format!("split-MX read failed: {e}"))?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if len > MAX_RPC_FRAME_BYTES {
            return Err("split-MX incoming frame exceeds limit".to_string());
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            timeout(SPLIT_MX_IO_TIMEOUT, self.stream.read_exact(&mut payload))
                .await
                .map_err(|_| "split-MX payload timeout".to_string())?
                .map_err(|e| format!("split-MX payload read failed: {e}"))?;
        }
        let seq = self.recv_seq;
        self.recv_seq = self.recv_seq.wrapping_add(1);
        let seq_bytes = seq.to_be_bytes();
        let expected = hmac_sha256_slices(
            &self.hmac_key,
            &[b"elektrine-split-mx-wire-v2\0", &seq_bytes, &payload],
        );
        if !bool::from(hdr[4..36].ct_eq(&expected)) {
            return Err("split-MX HMAC authentication failed".to_string());
        }
        Ok(payload)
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
    },
    DeriveHandshakeSecrets {
        th_sh_b64: String,
    },
    SignCertVerify {
        th_cert_b64: String,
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
    EnterBlindData {
        epoch: u32,
        x25519_pub_b64: String,
        mlkem768_ek_b64: String,
    },
    DecryptBlindDataRecord {
        nonce_b64: String,
        aad_b64: String,
        ciphertext_b64: String,
        expected_tag_b64: String,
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
struct EnterBlindDataResp {
    sealed_eph_b: JsonValue,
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

async fn exchange_bool_triples(
    party: PartyId,
    count: usize,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<BoolTripleCursor, String> {
    let mut u = Zeroizing::new(vec![0u8; count]);
    let mut v = Zeroizing::new(vec![0u8; count]);
    getrandom::fill(&mut *u).map_err(|e| e.to_string())?;
    getrandom::fill(&mut *v).map_err(|e| e.to_string())?;

    let (m_out, rb) = iknp_r
        .extend(&v, count * 8)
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

    let (cross_out, corr_out) = ot_bool_cross_sender(&u, &sb).map_err(|e| e.to_string())?;
    let corr_in = match party {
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
    let cross_in = ot_bool_cross_receiver(&v, &corr_in, &rb).map_err(|e| e.to_string())?;
    let triples =
        assemble_bool_beaver_triples(&u, &v, &cross_out, &cross_in).map_err(|e| e.to_string())?;
    Ok(BoolTripleCursor::new(triples))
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
    let mut corr_in = Vec::with_capacity(count * 128);
    for chunk in corr_in_raw.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        corr_in.push(blk);
    }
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
    let mut cts = Vec::with_capacity(ys.len() * 255);
    for chunk in ct_flat.chunks_exact(32) {
        let mut c = [0u8; 32];
        c.copy_from_slice(chunk);
        cts.push(c);
    }
    ot_mta_mod_p_receiver(ys, &cts, &rb).map_err(|e| e.to_string())
}

async fn run_mta_p256_sender(
    xs: &[P256Scalar],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
) -> Result<Vec<P256Scalar>, String> {
    let m_raw = ch.recv_bytes().await?;
    let m = decode_iknp_matrix(&m_raw)?;
    let sb = iknp_s.process_matrix(&m).map_err(|e| e.to_string())?;
    let (a_shares, cts) = ot_mta_p256_sender(xs, &sb).map_err(|e| e.to_string())?;
    let mut ct_flat = Vec::with_capacity(cts.len() * 32);
    for ct in &cts {
        ct_flat.extend_from_slice(ct);
    }
    ch.send_bytes(&ct_flat).await?;
    Ok(a_shares)
}

async fn run_mta_p256_receiver(
    ys: &[P256Scalar],
    ch: &mut AuthChannel,
    iknp_r: &mut IknpReceiver,
) -> Result<Vec<P256Scalar>, String> {
    let choices = mta_p256_pack_choice_bits(ys);
    let (m, rb) = iknp_r
        .extend(&choices, ys.len() * 256)
        .map_err(|e| e.to_string())?;
    ch.send_bytes(&encode_iknp_matrix(&m)).await?;
    let ct_flat = ch.recv_bytes().await?;
    if ct_flat.len() != ys.len() * 256 * 32 {
        return Err("invalid P-256 MtA ciphertext payload".to_string());
    }
    let mut cts = Vec::with_capacity(ys.len() * 256);
    for chunk in ct_flat.chunks_exact(32) {
        let mut c = [0u8; 32];
        c.copy_from_slice(chunk);
        cts.push(c);
    }
    ot_mta_p256_receiver(ys, &cts, &rb).map_err(|e| e.to_string())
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
    let peer_r: [u8; 65] = match party {
        PartyId::A => {
            let commit_1 = commit_p256_nonce_point(&own_r);
            ch.send_bytes(&commit_1).await?;
            let r2_raw = ch.recv_bytes().await?;
            let r2: [u8; 65] = r2_raw
                .try_into()
                .map_err(|_| "invalid mx-2 P-256 R2 point".to_string())?;
            ch.send_bytes(&own_r).await?;
            r2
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
            r1
        }
    };

    let (r_be, mta_inputs) = nonce
        .prepare_mta_inputs(key, &peer_r, &msg_hash)
        .map_err(|e| e.to_string())?;

    match party {
        PartyId::A => {
            let alpha = run_mta_p256_sender(&mta_inputs, ch, iknp_s).await?;
            let s1 = alpha[0].add(alpha[1]);
            let s2_raw = ch.recv_bytes().await?;
            let s2_be: [u8; 32] = s2_raw
                .try_into()
                .map_err(|_| "invalid mx-2 P-256 signature share".to_string())?;
            let s2 = P256Scalar::from_be_bytes_mod_n(&s2_be);
            let der_sig = finalize_p256_threshold_signature(
                key.group_pubkey(),
                &msg_hash,
                &r_be,
                s1,
                s2,
            )
            .map_err(|e| format!("2PC P-256 CertVerify verify failed: {e}"))?;
            Ok(Some(der_sig))
        }
        PartyId::B => {
            let beta = run_mta_p256_receiver(&mta_inputs, ch, iknp_r).await?;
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
    let own_sig_share = frost_sign_share(share, nonces, &commitments, preimage)
        .map_err(|e| e.to_string())?;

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
    if partial.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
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
        } else if (matches!(*verb, "EHLO" | "HELO" | "NOOP") && upper.starts_with(&format!("{verb} ")))
            || (matches!(*verb, "MAIL FROM:" | "RCPT TO:") && upper.starts_with(verb))
        {
            return true;
        }
    }
    false
}

/// Validates decrypted SMTP envelope bytes unilaterally on `mx-2` BEFORE releasing `ks_b`.
/// Latches `envelope_closed = true` immediately upon seeing `DATA\r\n` or `QUIT\r\n`.
fn validate_envelope_smtp_chunk(
    line_buf: &mut Vec<u8>,
    chunk: &[u8],
    envelope_closed: &mut bool,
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
            consumed = i + 2;
            i = consumed;
            if closes_envelope {
                if consumed < bytes.len() {
                    return Err("trailing bytes after DATA/QUIT forbidden in envelope record".to_string());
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
    party: PartyId,
    ch: &mut AuthChannel,
    wire_self: &[u8],
) -> Result<Vec<u8>, String> {
    match party {
        PartyId::A => {
            ch.send_bytes(wire_self).await?;
            ch.recv_bytes().await
        }
        PartyId::B => {
            let peer = ch.recv_bytes().await?;
            ch.send_bytes(wire_self).await?;
            Ok(peer)
        }
    }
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

async fn run_2pc_gcm_record(
    party: PartyId,
    rk: [[u8; 16]; 11],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 16],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<Vec<u8>, String> {
    let num_payload_blocks = ciphertext.len().div_ceil(16);
    let total_aes_blocks = 2 + num_payload_blocks;

    let mut pub_blocks = Vec::with_capacity(total_aes_blocks);
    pub_blocks.push([0u8; 16]);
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

    let aes_out = if total_aes_blocks <= GC_MAX_AES_BLOCKS {
        match party {
            PartyId::A => {
                let mut rk_flat = Zeroizing::new([0u8; 176]);
                for r in 0..11 {
                    rk_flat[r * 16..(r + 1) * 16].copy_from_slice(&rk[r]);
                }
                let (mat, rec_batch) = iknp_r
                    .extend(&*rk_flat, GC_AES_BLOCKS_EVAL_BITS)
                    .map_err(|e| e.to_string())?;
                ch.send_bytes(&encode_iknp_matrix(&mat)).await?;
                let payload_raw = ch.recv_bytes().await?;
                let payload = decode_gc_payload(&payload_raw)?;
                tokio::task::spawn_blocking(move || {
                    gc_aes128_blocks_eval(&rk, &pub_blocks, &payload, &rec_batch)
                })
                .await
                .map_err(|e| format!("GC eval join error: {e}"))?
                .map_err(|e| e.to_string())?
            }
            PartyId::B => {
                let mat_raw = ch.recv_bytes().await?;
                let mat = decode_iknp_matrix(&mat_raw)?;
                let snd_batch = iknp_s.process_matrix(&mat).map_err(|e| e.to_string())?;
                let (payload, out_b) = tokio::task::spawn_blocking(move || {
                    gc_aes128_blocks_garble(&rk, &pub_blocks, &snd_batch)
                })
                .await
                .map_err(|e| format!("GC garble join error: {e}"))?
                .map_err(|e| e.to_string())?;
                ch.send_bytes(&encode_gc_payload(&payload)).await?;
                out_b
            }
        }
    } else {
        let bool_needed = GmwAes128Blocks::triples_needed(total_aes_blocks) + 16;
        let mut bool_cur = exchange_bool_triples(party, bool_needed, ch, iknp_s, iknp_r).await?;
        let (mut aes, mut wire) =
            GmwAes128Blocks::start(party, rk, &pub_blocks, &mut bool_cur)
                .map_err(|e| e.to_string())?;
        loop {
            let peer_wire = exchange_round_bytes(party, ch, &wire).await?;
            match aes
                .advance(&peer_wire, &mut bool_cur)
                .map_err(|e| e.to_string())?
            {
                Ok(blocks) => break blocks,
                Err(next_wire) => wire = next_wire,
            }
        }
    };

    let ghash_blocks = GmwGhashTag::build_ghash_blocks(aad, ciphertext).len();
    let gf_needed = GmwGhashTag::triples_needed(ghash_blocks);
    let mut gf_cur = exchange_gf128_triples(party, gf_needed, ch, iknp_s, iknp_r).await?;
    let (mut ghash, mut step) =
        GmwGhashTag::start(party, aes_out[0], aes_out[1], aad, ciphertext, &mut gf_cur)
            .map_err(|e| e.to_string())?;
    let tag_share_self = loop {
        match step {
            Ok(tag_share) => break tag_share,
            Err(wire) => {
                let peer_wire = exchange_round_bytes(party, ch, &wire).await?;
                step = ghash
                    .advance(&peer_wire, &mut gf_cur)
                    .map_err(|e| e.to_string())?;
            }
        }
    };

    let tag_peer_raw = exchange_round_bytes(party, ch, &tag_share_self).await?;
    let tag_share_peer: [u8; 16] = tag_peer_raw
        .try_into()
        .map_err(|_| "invalid peer GHASH tag share".to_string())?;
    GmwGhashTag::verify_opened_tag(&tag_share_self, &tag_share_peer, expected_tag)
        .map_err(|_| "2PC AES-128-GCM tag verification failed".to_string())?;

    let mut ks_share = Vec::with_capacity(ciphertext.len());
    for i in 0..ciphertext.len() {
        ks_share.push(aes_out[2 + (i / 16)][i % 16]);
    }
    Ok(ks_share)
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
            run_mta_sender(&[x_self, y_self, Fe25519::D.mul(x_self).mul(y_self)], ch, iknp_s).await?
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

fn build_sealed_v4_json(
    epoch: u32,
    x25519_pub: &[u8; 32],
    mlkem768_ek: &[u8; 1184],
    eph_key: &[u8; 32],
    kind: &str,
) -> Result<JsonValue, String> {
    let key_epoch = KeyEpoch::new(u8::try_from(epoch).map_err(|_| "invalid key epoch".to_string())?)
        .map_err(|e| e.to_string())?;
    let payload_json = Zeroizing::new(
        serde_json::to_vec(&json!({
            "eph_b64": BASE64.encode(eph_key),
            "elektrine": {
                "purpose": "elektrine-private-mailbox",
                "version": 4,
                "kind": kind,
            }
        }))
        .map_err(|e| format!("failed to serialize split-MX ephemeral payload: {e}"))?,
    );
    let sealed = seal_mailbox_hybrid_v4_blob(
        key_epoch,
        x25519_pub,
        mlkem768_ek,
        &payload_json,
        kind,
        BODY_BLOB_LEN.min(256),
    )
    .map_err(|e| format!("failed to seal split-MX ephemeral key: {e}"))?;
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

pub struct SplitMxPeerServer {
    hmac_key: Zeroizing<Vec<u8>>,
    threshold_tls: Option<SplitMxThresholdTlsIdentity>,
}

impl SplitMxPeerServer {
    pub fn new(hmac_key: Vec<u8>) -> Self {
        Self {
            hmac_key: Zeroizing::new(hmac_key),
            threshold_tls: None,
        }
    }

    pub fn new_with_threshold_tls(
        hmac_key: Vec<u8>,
        threshold_tls: Option<SplitMxThresholdTlsIdentity>,
    ) -> Self {
        Self {
            hmac_key: Zeroizing::new(hmac_key),
            threshold_tls,
        }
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
        let mut ch = AuthChannel::new(stream, self.hmac_key.to_vec());
        let (mut iknp_s, mut iknp_r) = setup_bidirectional_iknp_server(&mut ch).await?;

        let mut x25519_b: Option<SplitMxX25519Share> = None;
        let mut client_u: Option<[u8; 32]> = None;
        let mut derived_1_b: Option<[u8; 32]> = None;
        let mut cert_verify_signed = false;
        let mut rk_b: Option<[[u8; 16]; 11]> = None;
        let mut client_app_iv: Option<[u8; 12]> = None;
        let mut client_app_seq: u64 = 0;
        let mut envelope_closed = false;
        let mut envelope_records: usize = 0;
        let mut envelope_bytes: usize = 0;
        let mut envelope_line_buf: Vec<u8> = Vec::new();
        let mut blind_mode = false;
        let mut eph_b: Option<Zeroizing<[u8; 32]>> = None;
        let mut blind_offset: usize = 0;
        let mut tail5_b = [0u8; 5];
        let mut tail_filled: usize = 0;

        loop {
            let cmd: PeerCmd = match ch.recv_json().await {
                Ok(c) => c,
                Err(_) => break,
            };
            match cmd {
                PeerCmd::InitHandshake {
                    client_x25519_u_b64,
                } => {
                    let cu: [u8; 32] = decode_fixed_b64(&client_x25519_u_b64)?;
                    let share = SplitMxX25519Share::generate().map_err(|e| e.to_string())?;
                    let pub_b = share.edwards_public_bytes();
                    x25519_b = Some(share);
                    client_u = Some(cu);
                    ch.send_json(&InitHandshakeResp {
                        mx2_edwards_pub_b64: BASE64.encode(&pub_b),
                    })
                    .await?;
                }
                PeerCmd::DeriveHandshakeSecrets { th_sh_b64 } => {
                    let th_sh: [u8; 32] = decode_fixed_b64(&th_sh_b64)?;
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

                    // 1-RTT Half-Gates Yao Garbled Circuit: A2B + HKDF-Extract + 3x Derive-Secret.
                    // derived_1 is masked with Garbler's private d1_b inside the circuit!
                    let d0 = tls13_derived_0();
                    let mat_raw = ch.recv_bytes().await?;
                    let mat = decode_iknp_matrix(&mat_raw)?;
                    let snd_batch = iknp_s.process_matrix(&mat).map_err(|e| e.to_string())?;
                    let (payload, d1_b) = tokio::task::spawn_blocking(move || {
                        gc_handshake_garble(u_b, &d0, &th_sh, &snd_batch)
                    })
                    .await
                    .map_err(|e| format!("GC handshake garble join error: {e}"))?
                    .map_err(|e| e.to_string())?;
                    ch.send_bytes(&encode_gc_payload(&payload)).await?;
                    derived_1_b = Some(d1_b);
                }
                PeerCmd::SignCertVerify { th_cert_b64 } => {
                    if derived_1_b.is_none() || rk_b.is_some() || cert_verify_signed {
                        return Err("SignCertVerify allowed once between handshake and app secrets".to_string());
                    }
                    let id = self
                        .threshold_tls
                        .as_ref()
                        .ok_or_else(|| "mx-2 has no threshold TLS identity configured".to_string())?;
                    let th_cert: [u8; 32] = decode_fixed_b64(&th_cert_b64)?;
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
                        return Err("SignCsr only allowed as standalone session command".to_string());
                    }
                    let clean_host = validate_csr_hostname(&hostname)?;
                    let id = self
                        .threshold_tls
                        .as_ref()
                        .ok_or_else(|| "mx-2 has no threshold TLS identity configured".to_string())?;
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

                    // 1-RTT Half-Gates Yao Garbled Circuit: master_secret + s_ap + c_ap + key + iv + AES-128 Key Schedule.
                    // client_app_key and all 11 AES round keys stay strictly secret-shared!
                    let mat_raw = ch.recv_bytes().await?;
                    let mat = decode_iknp_matrix(&mat_raw)?;
                    let snd_batch = iknp_s.process_matrix(&mat).map_err(|e| e.to_string())?;
                    let (payload, iv_share_b, rkeys) = tokio::task::spawn_blocking(move || {
                        gc_app_secrets_garble(&d1_b, &th_sf, &snd_batch)
                    })
                    .await
                    .map_err(|e| format!("GC app garble join error: {e}"))?
                    .map_err(|e| e.to_string())?;
                    ch.send_bytes(&encode_gc_payload(&payload)).await?;
                    rk_b = Some(rkeys);

                    // Exchange public client_app_iv shares (12B) so mx-2 enforces monotonic
                    // TLS 1.3 client_app_seq nonces on every record!
                    ch.send_bytes(&iv_share_b).await?;
                    let iv_share_a_raw = ch.recv_bytes().await?;
                    let iv_share_a: [u8; 12] = iv_share_a_raw
                        .try_into()
                        .map_err(|_| "invalid iv_share_a from mx-1".to_string())?;
                    let mut full_iv = [0u8; 12];
                    for i in 0..12 {
                        full_iv[i] = iv_share_a[i] ^ iv_share_b[i];
                    }
                    client_app_iv = Some(full_iv);
                    client_app_seq = 0;
                }
                PeerCmd::DecryptEnvelopeRecord {
                    nonce_b64,
                    aad_b64,
                    ciphertext_b64,
                    expected_tag_b64,
                } => {
                    // ONE-WAY RATCHET: refuse to open ANY plaintext once DATA seen or BlindDataMode active!
                    if blind_mode || envelope_closed {
                        return Err("Envelope decryption forbidden after DATA/BlindDataMode".to_string());
                    }
                    let rk = rk_b.ok_or_else(|| "missing rk_b".to_string())?;
                    let base_iv = client_app_iv.ok_or_else(|| "missing client_app_iv".to_string())?;
                    let nonce: [u8; 12] = decode_fixed_b64(&nonce_b64)?;
                    let expected_nonce = compute_tls13_record_nonce(&base_iv, client_app_seq);
                    if !bool::from(nonce.ct_eq(&expected_nonce)) {
                        return Err("non-monotonic TLS 1.3 record nonce rejected by mx-2".to_string());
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
                        return Err("Envelope total byte/record budget exceeded on mx-2".to_string());
                    }
                    envelope_records += 1;
                    envelope_bytes += ct.len();

                    let tag: [u8; 16] = decode_fixed_b64(&expected_tag_b64)?;
                    let mut ks_b = run_2pc_gcm_record(
                        PartyId::B,
                        rk,
                        &nonce,
                        &aad,
                        &ct,
                        &tag,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;

                    // Require mx-1 to commit ks_a FIRST so mx-2 validates the reconstructed
                    // SMTP envelope command BEFORE releasing ks_b!
                    let ks_a = ch.recv_bytes().await?;
                    if ks_a.len() != ct.len() {
                        zeroize_with_fence(&mut ks_b);
                        return Err("envelope ks_a length mismatch".to_string());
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
                PeerCmd::EnterBlindData {
                    epoch,
                    x25519_pub_b64,
                    mlkem768_ek_b64,
                } => {
                    let xpub: [u8; 32] = decode_fixed_b64(&x25519_pub_b64)?;
                    let ek: [u8; 1184] = decode_fixed_b64(&mlkem768_ek_b64)?;
                    let mut k_b = Zeroizing::new([0u8; 32]);
                    getrandom::fill(&mut *k_b).map_err(|e| e.to_string())?;
                    let sealed_eph_b =
                        build_sealed_v4_json(epoch, &xpub, &ek, &k_b, "split_mx_eph_b")?;
                    envelope_closed = true;
                    blind_mode = true;
                    eph_b = Some(k_b);
                    blind_offset = 0;
                    tail5_b = [0u8; 5];
                    tail_filled = 0;
                    ch.send_json(&EnterBlindDataResp { sealed_eph_b }).await?;
                }
                PeerCmd::DecryptBlindDataRecord {
                    nonce_b64,
                    aad_b64,
                    ciphertext_b64,
                    expected_tag_b64,
                } => {
                    if !blind_mode {
                        return Err("Not in BlindDataMode".to_string());
                    }
                    let rk = rk_b.ok_or_else(|| "missing rk_b".to_string())?;
                    let base_iv = client_app_iv.ok_or_else(|| "missing client_app_iv".to_string())?;
                    let k_b = eph_b.as_ref().ok_or_else(|| "missing eph_b".to_string())?;
                    let nonce: [u8; 12] = decode_fixed_b64(&nonce_b64)?;
                    let expected_nonce = compute_tls13_record_nonce(&base_iv, client_app_seq);
                    if !bool::from(nonce.ct_eq(&expected_nonce)) {
                        return Err("non-monotonic TLS 1.3 DATA record nonce rejected by mx-2".to_string());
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
                    if ct.is_empty() {
                        return Err("empty TLS 1.3 inner record".to_string());
                    }
                    let tag: [u8; 16] = decode_fixed_b64(&expected_tag_b64)?;

                    let mut ks_b = run_2pc_gcm_record(
                        PartyId::B,
                        rk,
                        &nonce,
                        &aad,
                        &ct,
                        &tag,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;

                    // Open ONLY the single trailing inner TLS 1.3 content-type byte!
                    let ct_type_share_b = *ks_b.last().unwrap();
                    let _ = exchange_round_bytes(PartyId::B, &mut ch, &[ct_type_share_b]).await?;
                    let payload_len = ks_b.len() - 1;
                    let payload_ks_b = &ks_b[..payload_len];

                    // Update sliding 5-byte tail share window for 1-bit EOD detector
                    update_tail5(&mut tail5_b, &mut tail_filled, payload_ks_b);

                    // 1-RTT Half-Gates GC 1-bit EOD detector (\r\n.\r\n)
                    let eod_mat_raw = ch.recv_bytes().await?;
                    let eod_mat = decode_iknp_matrix(&eod_mat_raw)?;
                    let eod_snd = iknp_s.process_matrix(&eod_mat).map_err(|e| e.to_string())?;
                    let (eod_payload, eod_bit_b) =
                        gc_eod_garble(&tail5_b, &eod_snd).map_err(|e| e.to_string())?;
                    ch.send_bytes(&encode_gc_payload(&eod_payload)).await?;
                    let _ = exchange_round_bytes(PartyId::B, &mut ch, &[eod_bit_b]).await?;

                    // Mask ks_b with recipient-only mask_b (using stream offset) -> pure random noise!
                    let mask_b =
                        derive_recipient_mask_stream_at(k_b, b"mx2", blind_offset, payload_len);
                    blind_offset = blind_offset.saturating_add(payload_len);
                    let mut masked_share_b = Vec::with_capacity(payload_len);
                    for i in 0..payload_len {
                        masked_share_b.push(payload_ks_b[i] ^ mask_b[i]);
                    }
                    zeroize_with_fence(&mut ks_b);
                    ch.send_bytes(&masked_share_b).await?;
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
    eph_a: Option<Zeroizing<[u8; 32]>>,
    blind_offset: usize,
    tail5_a: [u8; 5],
    tail_filled: usize,
}

impl SplitMxPeerClient {
    pub async fn connect(peer_addr: &str, hmac_key: &[u8]) -> Result<Self, String> {
        let stream = timeout(SPLIT_MX_IO_TIMEOUT, TcpStream::connect(peer_addr))
            .await
            .map_err(|_| format!("split-MX connect timeout to {peer_addr}"))?
            .map_err(|e| format!("split-MX connect failed to {peer_addr}: {e}"))?;
        let mut ch = AuthChannel::new(stream, hmac_key.to_vec());
        let (iknp_s, iknp_r) = setup_bidirectional_iknp_client(&mut ch).await?;
        Ok(Self {
            ch,
            iknp_s,
            iknp_r,
            x25519_a: None,
            client_u: None,
            derived_1_a: None,
            rk_a: None,
            eph_a: None,
            blind_offset: 0,
            tail5_a: [0u8; 5],
            tail_filled: 0,
        })
    }

    /// Generates `mx-1` + `mx-2` additive X25519 shares and returns the combined
    /// RFC 7748 32-byte Montgomery public key for TLS 1.3 `ServerHello`.
    pub async fn init_handshake(&mut self, client_x25519_u: &[u8; 32]) -> Result<[u8; 32], String> {
        let share_a = SplitMxX25519Share::generate().map_err(|e| e.to_string())?;
        let pub_a = share_a.edwards_public_bytes();
        self.ch
            .send_json(&PeerCmd::InitHandshake {
                client_x25519_u_b64: BASE64.encode(client_x25519_u),
            })
            .await?;
        let resp: InitHandshakeResp = self.ch.recv_json().await?;
        let pub_b: [u8; 32] = decode_fixed_b64(&resp.mx2_edwards_pub_b64)?;
        let combined_u =
            SplitMxX25519Share::combine_to_x25519_public(&pub_a, &pub_b).map_err(|e| e.to_string())?;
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

        // 1-RTT Half-Gates Yao Garbled Circuit: A2B + HKDF-Extract + 3x Derive-Secret.
        let d0 = tls13_derived_0();
        let u_a_le = Zeroizing::new(u_a.to_le_bytes());
        let (mat, rec_batch) = self
            .iknp_r
            .extend(&*u_a_le, GC_HANDSHAKE_EVAL_BITS)
            .map_err(|e| e.to_string())?;
        self.ch.send_bytes(&encode_iknp_matrix(&mat)).await?;
        let payload_raw = self.ch.recv_bytes().await?;
        let payload = decode_gc_payload(&payload_raw)?;
        let th_sh_copy = *th_sh;
        let (client_hs_secret, server_hs_secret, d1_a) = tokio::task::spawn_blocking(move || {
            gc_handshake_eval(u_a, &d0, &th_sh_copy, &payload, &rec_batch)
        })
        .await
        .map_err(|e| format!("GC handshake eval join error: {e}"))?
        .map_err(|e| e.to_string())?;
        self.derived_1_a = Some(d1_a);
        Ok(HandshakeTrafficSecrets {
            client_hs_secret,
            server_hs_secret,
        })
    }

    /// Jointly signs the RFC 8446 TLS 1.3 `CertificateVerify` handshake signature
    /// with `mx-2` using 2-of-2 Threshold ECDSA P-256 or 2-of-2 FROST Ed25519.
    /// Neither MX ever holds the full TLS certificate private key.
    pub async fn sign_cert_verify(
        &mut self,
        identity: &SplitMxThresholdTlsIdentity,
        th_cert: &[u8; 32],
    ) -> Result<(SignatureScheme, Vec<u8>), String> {
        let preimage = build_tls13_server_cert_verify_preimage(th_cert)
            .map_err(|e| format!("CertVerify preimage error: {e}"))?;
        self.ch
            .send_json(&PeerCmd::SignCertVerify {
                th_cert_b64: BASE64.encode(th_cert),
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

        // 1-RTT Half-Gates Yao Garbled Circuit: master_secret + s_ap + c_ap + key + iv + AES-128 Key Schedule.
        let (mat, rec_batch) = self
            .iknp_r
            .extend(&d1_a, GC_APP_SECRETS_EVAL_BITS)
            .map_err(|e| e.to_string())?;
        self.ch.send_bytes(&encode_iknp_matrix(&mat)).await?;
        let payload_raw = self.ch.recv_bytes().await?;
        let payload = decode_gc_payload(&payload_raw)?;
        let th_sf_copy = *th_sf;
        let (server_app_secret, iv_share_a, rkeys) = tokio::task::spawn_blocking(move || {
            gc_app_secrets_eval(&d1_a, &th_sf_copy, &payload, &rec_batch)
        })
        .await
        .map_err(|e| format!("GC app eval join error: {e}"))?
        .map_err(|e| e.to_string())?;
        self.rk_a = Some(rkeys);

        let iv_share_b_raw = self.ch.recv_bytes().await?;
        if iv_share_b_raw.len() != 12 {
            return Err("invalid iv_share_b from mx-2".to_string());
        }
        // Send iv_share_a to mx-2 so mx-2 computes and enforces monotonic TLS 1.3 nonces
        self.ch.send_bytes(&iv_share_a).await?;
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
        let ks_a = run_2pc_gcm_record(
            PartyId::A,
            rk,
            nonce,
            aad,
            ciphertext,
            expected_tag,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;
        // Send ks_a FIRST so mx-2 validates SMTP envelope commands before releasing ks_b
        self.ch.send_bytes(&ks_a).await?;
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

    /// Permanently latches `mx-2` into `BlindDataMode` and seals fresh independent
    /// ephemeral mask keys `eph_a` (on `mx-1`) and `eph_b` (on `mx-2`) to the
    /// recipient's X25519 + ML-KEM-768 public key.
    pub async fn enter_blind_data(
        &mut self,
        epoch: u32,
        x25519_pub: &[u8; 32],
        mlkem768_ek: &[u8; 1184],
    ) -> Result<(JsonValue, JsonValue), String> {
        let mut k_a = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *k_a).map_err(|e| e.to_string())?;
        let sealed_eph_a = build_sealed_v4_json(epoch, x25519_pub, mlkem768_ek, &k_a, "split_mx_eph_a")?;

        self.ch
            .send_json(&PeerCmd::EnterBlindData {
                epoch,
                x25519_pub_b64: BASE64.encode(x25519_pub),
                mlkem768_ek_b64: BASE64.encode(mlkem768_ek),
            })
            .await?;
        let resp: EnterBlindDataResp = self.ch.recv_json().await?;
        self.eph_a = Some(k_a);
        self.blind_offset = 0;
        self.tail5_a = [0u8; 5];
        self.tail_filled = 0;
        Ok((sealed_eph_a, resp.sealed_eph_b))
    }

    /// Decrypts a TLS 1.3 SMTP `DATA` record directly into double-masked ciphertext
    /// (`Plaintext ^ mask_a ^ mask_b`) + 1-bit `is_eod` without EVER revealing plaintext
    /// on either `mx-1` or `mx-2`.
    pub async fn decrypt_blind_data_record(
        &mut self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        expected_tag: &[u8; 16],
    ) -> Result<BlindDataRecordOutput, String> {
        let rk = self.rk_a.ok_or_else(|| "missing rk_a".to_string())?;
        let k_a = self.eph_a.as_ref().ok_or_else(|| "not in blind data mode".to_string())?.clone();
        if ciphertext.is_empty() {
            return Err("empty TLS 1.3 inner record".to_string());
        }

        self.ch
            .send_json(&PeerCmd::DecryptBlindDataRecord {
                nonce_b64: BASE64.encode(nonce),
                aad_b64: BASE64.encode(aad),
                ciphertext_b64: BASE64.encode(ciphertext),
                expected_tag_b64: BASE64.encode(expected_tag),
            })
            .await?;

        let mut ks_a = run_2pc_gcm_record(
            PartyId::A,
            rk,
            nonce,
            aad,
            ciphertext,
            expected_tag,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;

        // Open ONLY the single trailing TLS 1.3 inner content-type byte (must be 0x17 application_data).
        let last_idx = ciphertext.len() - 1;
        let ct_type_share_a = ciphertext[last_idx] ^ ks_a[last_idx];
        let peer_ct_type = exchange_round_bytes(PartyId::A, &mut self.ch, &[ct_type_share_a]).await?;
        let inner_type = ct_type_share_a ^ peer_ct_type[0];
        if inner_type != 0x17 {
            return Err(format!("unexpected TLS 1.3 inner content type 0x{inner_type:02x} during DATA"));
        }

        let payload_len = last_idx;
        let mut share_a = Vec::with_capacity(payload_len);
        for i in 0..payload_len {
            share_a.push(ciphertext[i] ^ ks_a[i]);
        }
        zeroize_with_fence(&mut ks_a);

        // Update sliding 5-byte tail share window for 1-bit EOD detector
        update_tail5(&mut self.tail5_a, &mut self.tail_filled, &share_a);

        // 1-RTT Half-Gates GC 1-bit EOD detector (\r\n.\r\n)
        let (eod_mat, eod_rec) = self
            .iknp_r
            .extend(&self.tail5_a, GC_EOD_EVAL_BITS)
            .map_err(|e| e.to_string())?;
        self.ch.send_bytes(&encode_iknp_matrix(&eod_mat)).await?;
        let eod_payload_raw = self.ch.recv_bytes().await?;
        let eod_payload = decode_gc_payload(&eod_payload_raw)?;
        let eod_bit_a =
            gc_eod_eval(&self.tail5_a, &eod_payload, &eod_rec).map_err(|e| e.to_string())?;
        let eod_bit_b = exchange_round_bytes(PartyId::A, &mut self.ch, &[eod_bit_a]).await?;
        let is_eod = self.tail_filled >= 5 && ((eod_bit_a ^ eod_bit_b[0]) & 1) == 1;

        let mask_a = derive_recipient_mask_stream_at(&k_a, b"mx1", self.blind_offset, payload_len);
        self.blind_offset = self.blind_offset.saturating_add(payload_len);
        let masked_share_b = self.ch.recv_bytes().await?;
        if masked_share_b.len() != payload_len {
            return Err("masked share_b length mismatch".to_string());
        }

        // Combined = (CT ^ ks_a ^ mask_a) ^ (ks_b ^ mask_b) = Plaintext ^ mask_a ^ mask_b!
        let mut combined = Vec::with_capacity(payload_len);
        for i in 0..payload_len {
            combined.push(share_a[i] ^ mask_a[i] ^ masked_share_b[i]);
        }
        zeroize_with_fence(&mut share_a);

        Ok(BlindDataRecordOutput {
            double_masked_payload: combined,
            is_eod,
        })
    }

    pub async fn close(mut self) {
        let _ = self.ch.send_json(&PeerCmd::Close).await;
    }
}

fn update_tail5(tail: &mut [u8; 5], filled: &mut usize, chunk: &[u8]) {
    if chunk.len() >= 5 {
        tail.copy_from_slice(&chunk[chunk.len() - 5..]);
        *filled = 5;
    } else if !chunk.is_empty() {
        let n = chunk.len();
        let keep = 5 - n;
        tail.copy_within(n..5, 0);
        tail[keep..5].copy_from_slice(chunk);
        *filled = (*filled + n).min(5);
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

pub fn derive_recipient_mask_stream_at(
    ephemeral_key: &[u8; 32],
    domain_label: &[u8],
    offset: usize,
    len: usize,
) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let full = derive_recipient_mask_stream(ephemeral_key, domain_label, offset + len);
    full[offset..offset + len].to_vec()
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
        let srv = Arc::new(SplitMxPeerServer::new_with_threshold_tls(
            hmac_key.clone(),
            Some(id_b),
        ));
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
}
