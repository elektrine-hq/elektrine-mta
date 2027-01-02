//! RAM-only Monarch 2-of-N Threshold ECDSA P-256 (`secp256r1`) signing engine
//! for browser-trusted WebPKI Threshold-TLS 1.3 (`SignatureScheme::ECDSA_NISTP256_SHA256`).
//!
//! Security invariants:
//! - Shamir shares (`P256ShamirKeyShare`) live ONLY in `mlockall`-locked RAM and
//!   are never written to disk by the daemon.
//! - Ephemeral signing nonces (`P256ThresholdNonce`), Base-OT senders, and IKNP
//!   state live strictly in bounded, short-TTL (15s) in-RAM maps and are
//!   **atomically removed and consumed by value** on use, making nonce reuse
//!   structurally impossible.
//! - Every signing round validates `requester_node_id` and RFC 8446 preimages.
//!   and restricts preimages strictly to valid RFC 8446 TLS 1.3 server
//!   `CertificateVerify` messages or PKCS#10 `CertificationRequestInfo` payloads
//!   embedding this exact key's P-256 group public key.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    BaseOtSender, DKLS_MTA_GADGET_BITS, DklsMtaChoiceEncoding, DklsMtaSenderProof, IKNP_KAPPA,
    IknpExtMatrix, IknpReceiver, IknpReceiverBatch, IknpSender, P256Point, P256Scalar,
    P256ShamirKeyShare, P256ThresholdNonce, PSS_SEALED_SCALAR_LEN, PSS_TRANSPORT_PK_LEN, PartyId,
    PssTransportKeypair, base_ot_receiver_respond, derive_customer_tls_tweak,
    dkls_mta_p256_prepare_choices, dkls_mta_p256_receiver, dkls_mta_p256_sender,
    dkls_p256_presign_check_points, dkls_p256_signing_check_points_with_tweak,
    is_valid_tls13_server_cert_verify_preimage, normalize_and_validate_tweak_domain,
    p256_pss_combine_recovery_partials, p256_pss_generate_contribution,
    p256_pss_verify_recovered_share, p256_shamir_keygen_dealer, pss_derive_pairwise_recovery_blind,
    pss_open_scalar, pss_open_scalar_with_session, pss_seal_scalar, pss_seal_scalar_with_session,
    tweak_p256_pubkey_uncompressed, zeroize_with_fence,
};
use elektrine_ra_peer::handshake::VerifiedPeerIdentity;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::frost::valid_frost_key_id;
use crate::oracle::{BlindTokenBucket, DEFAULT_BLIND_ORACLE_BURST, DEFAULT_BLIND_ORACLE_RPS};

pub const MAX_P256_KEYS: usize = 16;
pub const MAX_PENDING_P256_SESSIONS: usize = 1_024;
pub const MAX_PENDING_P256_PRESIGS: usize = 1_024;
pub const MAX_PENDING_P256_PRESIGS_PER_PEER_KEY: usize = 128;
pub const P256_SESSION_TTL: Duration = Duration::from_secs(15);
pub const P256_PRESIG_TTL: Duration = Duration::from_secs(120);
pub const MAX_P256_MESSAGE_BYTES: usize = 16 * 1024;
const P256_MTA_TOTAL_OTS: usize = 2 * DKLS_MTA_GADGET_BITS;
const P256_PRESIG_MTA_TOTAL_OTS: usize = 3 * DKLS_MTA_GADGET_BITS;
const MAX_TRACKED_PEER_LIMITERS: usize = 256;
const PEER_QUARANTINE_DURATION: Duration = Duration::from_secs(60);
const MAX_CONSUMED_RECOVERY_SESSIONS: usize = 4_096;

struct ConsumedRecoverySessions {
    seen: HashSet<(String, String)>,
    order: VecDeque<(String, String)>,
}

impl ConsumedRecoverySessions {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn contains(&self, key_id: &str, recovery_id: &str) -> bool {
        self.seen
            .contains(&(key_id.to_string(), recovery_id.to_string()))
    }

    fn try_consume(&mut self, key_id: &str, recovery_id: &str) -> bool {
        let entry = (key_id.to_string(), recovery_id.to_string());
        if self.seen.contains(&entry) {
            return false;
        }
        if self.seen.len() >= MAX_CONSUMED_RECOVERY_SESSIONS
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(entry.clone());
        self.order.push_back(entry);
        true
    }
}

pub struct ParsedP256Token {
    pub key_id: String,
    pub key_share: P256ShamirKeyShare,
}

/// Parses an `mp1:<key_id>:<node_id>:<threshold>:<max_signers>:<share_hex_32B>:<group_pubkey_hex_65B>` token.
pub fn parse_p256_share_token(token: &str) -> Result<ParsedP256Token, String> {
    let trimmed = token.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 7 || parts[0] != "mp1" {
        return Err(
            "invalid P-256 token format (expected mp1:<key_id>:<node_id>:<t>:<n>:<share_hex>:<group_pk_hex>)"
                .to_string(),
        );
    }

    let key_id = parts[1].trim();
    if !valid_frost_key_id(key_id) {
        return Err("invalid P-256 key_id".to_string());
    }
    let node_id: u16 = parts[2]
        .parse()
        .map_err(|_| "invalid P-256 node_id".to_string())?;
    let threshold: u16 = parts[3]
        .parse()
        .map_err(|_| "invalid P-256 threshold".to_string())?;
    let max_signers: u16 = parts[4]
        .parse()
        .map_err(|_| "invalid P-256 max_signers".to_string())?;

    let mut share_vec = Zeroizing::new(
        HEXLOWER_PERMISSIVE
            .decode(parts[5].as_bytes())
            .map_err(|_| "malformed P-256 signing share hex".to_string())?,
    );
    if share_vec.len() != 32 {
        zeroize_with_fence(&mut *share_vec);
        return Err("P-256 signing share must be 32 bytes (64 hex chars)".to_string());
    }
    let mut share_arr = Zeroizing::new([0u8; 32]);
    share_arr.copy_from_slice(&share_vec);
    zeroize_with_fence(&mut *share_vec);

    let pk_vec = HEXLOWER_PERMISSIVE
        .decode(parts[6].as_bytes())
        .map_err(|_| "malformed P-256 group pubkey hex".to_string())?;
    if pk_vec.len() != 65 {
        zeroize_with_fence(&mut *share_arr);
        return Err("P-256 group pubkey must be 65 bytes uncompressed (130 hex chars)".to_string());
    }
    let mut pk_arr = [0u8; 65];
    pk_arr.copy_from_slice(&pk_vec);

    let key_share =
        P256ShamirKeyShare::from_bytes(node_id, threshold, max_signers, &share_arr, &pk_arr)
            .map_err(|e| {
                zeroize_with_fence(&mut *share_arr);
                e.to_string()
            })?;
    zeroize_with_fence(&mut *share_arr);

    Ok(ParsedP256Token {
        key_id: key_id.to_string(),
        key_share,
    })
}

pub fn format_p256_share_token(key_id: &str, key_share: &P256ShamirKeyShare) -> Zeroizing<String> {
    let mut share_bytes = key_share.signing_share_bytes();
    let mut share_hex = Zeroizing::new(HEXLOWER.encode(&*share_bytes));
    let pk_hex = HEXLOWER.encode(key_share.group_pubkey());
    let tok = Zeroizing::new(format!(
        "mp1:{key_id}:{}:{}:{}:{}:{pk_hex}",
        key_share.node_id, key_share.threshold, key_share.max_signers, *share_hex
    ));
    zeroize_with_fence(&mut *share_hex);
    zeroize_with_fence(&mut *share_bytes);
    tok
}

pub struct MonarchP256CeremonyOutput {
    pub key_id: String,
    pub threshold: u16,
    pub max_signers: u16,
    pub group_pubkey_hex: String,
    pub spki_sha256_hex: String,
    pub verifying_shares: Vec<(u16, String)>,
    pub node_tokens: Vec<(u16, Zeroizing<String>)>,
}

pub fn build_p256_spki_der(group_pubkey: &[u8; 65]) -> Vec<u8> {
    let mut der = Vec::with_capacity(91);
    der.extend_from_slice(&[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08,
        0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ]);
    der.extend_from_slice(group_pubkey);
    der
}

/// Generates a fresh 2-of-N Shamir P-256 key ceremony for Threshold-TLS.
pub fn generate_p256_ceremony(
    key_id: &str,
    threshold: u16,
    max_signers: u16,
) -> Result<MonarchP256CeremonyOutput, String> {
    if !valid_frost_key_id(key_id) {
        return Err("invalid P-256 key_id".to_string());
    }
    let shares = p256_shamir_keygen_dealer(threshold, max_signers).map_err(|e| e.to_string())?;
    let group_pk = *shares[0].group_pubkey();
    let group_pubkey_hex = HEXLOWER.encode(&group_pk);
    let spki_der = build_p256_spki_der(&group_pk);
    let spki_sha256_hex = HEXLOWER.encode(&Sha256::digest(&spki_der));
    let mut verifying_shares = Vec::with_capacity(shares.len());
    let mut node_tokens = Vec::with_capacity(shares.len());
    for s in &shares {
        let vk = s.verifying_share_bytes().map_err(|e| e.to_string())?;
        verifying_shares.push((s.node_id, HEXLOWER.encode(&vk)));
        node_tokens.push((s.node_id, format_p256_share_token(key_id, s)));
    }
    Ok(MonarchP256CeremonyOutput {
        key_id: key_id.to_string(),
        threshold,
        max_signers,
        group_pubkey_hex,
        spki_sha256_hex,
        verifying_shares,
        node_tokens,
    })
}

struct PendingR1B {
    key_id: String,
    requester_node_id: Option<String>,
    attested_peer_id: Option<String>,
    nonce: P256ThresholdNonce,
    base_ot: BaseOtSender,
    created_at: Instant,
}

struct PendingR2A {
    key_id: String,
    r_be: [u8; 32],
    x_in: [P256Scalar; 2],
    check_bases: [P256Point; 2],
    session_ctx: [u8; 32],
    iknp_s: IknpSender,
    requester_node_id: Option<String>,
    attested_peer_id: Option<String>,
    created_at: Instant,
}

struct PendingR3B {
    key_id: String,
    r_be: [u8; 32],
    encoding: DklsMtaChoiceEncoding,
    check_bases: [P256Point; 2],
    expected_x_pts: [P256Point; 2],
    session_ctx: [u8; 32],
    r_batch: IknpReceiverBatch,
    requester_node_id: Option<String>,
    attested_peer_id: Option<String>,
    created_at: Instant,
}

struct PendingPresignR2A {
    key_id: String,
    r_be: [u8; 32],
    x_in: [P256Scalar; 3],
    check_bases: [P256Point; 3],
    session_ctx: [u8; 32],
    iknp_s: IknpSender,
    requester_node_id: Option<String>,
    attested_peer_id: Option<String>,
    created_at: Instant,
}

struct PendingPresignR3B {
    key_id: String,
    r_be: [u8; 32],
    encoding: DklsMtaChoiceEncoding,
    check_bases: [P256Point; 3],
    expected_x_pts: [P256Point; 3],
    session_ctx: [u8; 32],
    r_batch: IknpReceiverBatch,
    requester_node_id: Option<String>,
    attested_peer_id: Option<String>,
    created_at: Instant,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct StoredP256Presig {
    #[zeroize(skip)]
    key_id: String,
    #[zeroize(skip)]
    requester_node_id: Option<String>,
    #[zeroize(skip)]
    attested_peer_id: Option<String>,
    r_be: [u8; 32],
    alpha: P256Scalar,
    beta: P256Scalar,
    #[zeroize(skip)]
    created_at: Instant,
}

impl StoredP256Presig {
    fn owner_bucket(&self) -> &str {
        self.attested_peer_id
            .as_deref()
            .or(self.requester_node_id.as_deref())
            .unwrap_or("unattributed")
    }
}

fn load_or_generate_pss_identity_keypair() -> Ed25519KeyPair {
    for env_name in [
        "MONARCH_PSS_IDENTITY_SEED_HEX",
        "MONARCH_FROST_DKG_IDENTITY_SEED_HEX",
    ] {
        if let Ok(raw) = std::env::var(env_name) {
            let trimmed = raw.trim();
            if let Ok(bytes) = HEXLOWER_PERMISSIVE.decode(trimmed.as_bytes())
                && bytes.len() == 32
                && let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(&bytes)
            {
                return kp;
            }
        }
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).expect("OS CSPRNG unavailable for P-256 PSS identity key");
    Ed25519KeyPair::from_seed_unchecked(&*seed).expect("valid 32-byte Ed25519 seed")
}

fn parse_pss_peer_identities_env() -> BTreeMap<u16, [u8; 32]> {
    let mut map = BTreeMap::new();
    for env_name in [
        "MONARCH_PSS_PEER_IDENTITIES",
        "MONARCH_FROST_DKG_PEER_IDENTITIES",
    ] {
        if let Ok(raw) = std::env::var(env_name) {
            for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((id_str, pk_hex)) = entry.split_once(':')
                    && let Ok(nid) = id_str.trim().parse::<u16>()
                    && nid > 0
                    && let Ok(bytes) = HEXLOWER_PERMISSIVE.decode(pk_hex.trim().as_bytes())
                    && bytes.len() == 32
                {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    map.entry(nid).or_insert(arr);
                }
            }
        }
    }
    map
}

pub fn canonical_p256_pss_transport_payload(transport_pubkey_hex: &str) -> String {
    format!(
        "elektrine-monarch-pss-transport-v1\nprotocol=p256\ntransport_pubkey={}\n",
        transport_pubkey_hex.trim().to_ascii_lowercase()
    )
}

fn canonical_attested_peer_id(peer: &VerifiedPeerIdentity) -> String {
    format!(
        "{}:{}:{}",
        peer.role,
        peer.chip_id_fp(),
        HEXLOWER.encode(&peer.ed25519_pub[..8])
    )
}

fn is_tls_p256_key_id(key_id: &str) -> bool {
    key_id.starts_with("tls_") || key_id == "edge_tls_p256"
}

#[allow(clippy::too_many_arguments)]
fn build_dkls_sign_session_ctx(
    key_id: &str,
    node_a: u16,
    node_b: u16,
    r_point_a: &[u8; 65],
    r_point_b: &[u8; 65],
    r_be: &[u8; 32],
    msg_hash: &[u8; 32],
    tweak: Option<P256Scalar>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"elektrine-monarch-p256-dkls-sign-v1\0");
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(node_a.to_be_bytes());
    h.update(node_b.to_be_bytes());
    h.update(r_point_a);
    h.update(r_point_b);
    h.update(r_be);
    h.update(msg_hash);
    match tweak {
        Some(t) => {
            h.update([1u8]);
            h.update(t.to_be_bytes());
        }
        None => {
            h.update([0u8]);
        }
    }
    h.finalize().into()
}

fn build_dkls_presign_session_ctx(
    key_id: &str,
    node_a: u16,
    node_b: u16,
    r_point_a: &[u8; 65],
    r_point_b: &[u8; 65],
    r_be: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"elektrine-monarch-p256-dkls-presign-v1\0");
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(node_a.to_be_bytes());
    h.update(node_b.to_be_bytes());
    h.update(r_point_a);
    h.update(r_point_b);
    h.update(r_be);
    h.finalize().into()
}

struct CachedP256PssProposal {
    sender_node_id: u16,
    peer_pks: BTreeMap<u16, [u8; PSS_TRANSPORT_PK_LEN]>,
    commitment: [u8; 65],
    sealed_deltas: serde_json::Map<String, JsonValue>,
}

pub struct MonarchP256State {
    keys: RwLock<HashMap<String, Arc<P256ShamirKeyShare>>>,
    key_epochs: RwLock<HashMap<String, u64>>,
    pss_proposals: Mutex<HashMap<(String, u64), CachedP256PssProposal>>,
    pss_transport_kp: PssTransportKeypair,
    pss_identity_kp: Ed25519KeyPair,
    pss_peer_identities: RwLock<BTreeMap<u16, [u8; 32]>>,
    consumed_recovery_sessions: Mutex<ConsumedRecoverySessions>,
    r1_b: Mutex<HashMap<[u8; 16], PendingR1B>>,
    r2_a: Mutex<HashMap<[u8; 16], PendingR2A>>,
    r3_b: Mutex<HashMap<[u8; 16], PendingR3B>>,
    presign_r2_a: Mutex<HashMap<[u8; 16], PendingPresignR2A>>,
    presign_r3_b: Mutex<HashMap<[u8; 16], PendingPresignR3B>>,
    presigs: Mutex<HashMap<[u8; 16], StoredP256Presig>>,
    rate_limiter: BlindTokenBucket,
    per_peer_rate_limiters: Mutex<HashMap<String, BlindTokenBucket>>,
    per_peer_rps: f64,
    per_peer_burst: f64,
    quarantined_peers: Mutex<HashMap<String, Instant>>,
    attested_requester_bindings: Mutex<HashMap<String, String>>,
}

impl Default for MonarchP256State {
    fn default() -> Self {
        Self::new(DEFAULT_BLIND_ORACLE_RPS, DEFAULT_BLIND_ORACLE_BURST)
    }
}

impl MonarchP256State {
    pub fn new(rps: f64, burst: f64) -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
            key_epochs: RwLock::new(HashMap::new()),
            pss_proposals: Mutex::new(HashMap::new()),
            pss_transport_kp: PssTransportKeypair::generate()
                .expect("OS CSPRNG unavailable for P-256 PSS transport key"),
            pss_identity_kp: load_or_generate_pss_identity_keypair(),
            pss_peer_identities: RwLock::new(parse_pss_peer_identities_env()),
            consumed_recovery_sessions: Mutex::new(ConsumedRecoverySessions::new()),
            r1_b: Mutex::new(HashMap::new()),
            r2_a: Mutex::new(HashMap::new()),
            r3_b: Mutex::new(HashMap::new()),
            presign_r2_a: Mutex::new(HashMap::new()),
            presign_r3_b: Mutex::new(HashMap::new()),
            presigs: Mutex::new(HashMap::new()),
            rate_limiter: BlindTokenBucket::new(rps, burst),
            per_peer_rate_limiters: Mutex::new(HashMap::new()),
            per_peer_rps: rps.max(1.0),
            per_peer_burst: burst.max(1.0),
            quarantined_peers: Mutex::new(HashMap::new()),
            attested_requester_bindings: Mutex::new(HashMap::new()),
        }
    }

    pub fn pss_transport_pubkey_hex(&self) -> String {
        HEXLOWER.encode(&self.pss_transport_kp.public_key_bytes())
    }

    pub fn pss_identity_pubkey_hex(&self) -> String {
        HEXLOWER.encode(self.pss_identity_kp.public_key().as_ref())
    }

    pub fn pss_transport_pubkey_sig_hex(&self) -> String {
        let pk_hex = self.pss_transport_pubkey_hex();
        let payload = canonical_p256_pss_transport_payload(&pk_hex);
        HEXLOWER.encode(self.pss_identity_kp.sign(payload.as_bytes()).as_ref())
    }

    pub fn set_pss_peer_identities(&self, peers: BTreeMap<u16, [u8; 32]>) {
        if let Ok(mut guard) = self.pss_peer_identities.write() {
            *guard = peers;
        }
    }

    /// Returns this Monarch node's X25519 PSS transport public key signed by its
    /// node identity key (`GET /api/v1/p256/pss/transport-pubkey`).
    pub fn handle_pss_transport_pubkey(&self) -> (u16, JsonValue) {
        let transport_pubkey_hex = self.pss_transport_pubkey_hex();
        let identity_pubkey_hex = self.pss_identity_pubkey_hex();
        let transport_pubkey_sig_hex = self.pss_transport_pubkey_sig_hex();
        (
            200,
            json!({
                "ok": true,
                "protocol": "p256",
                "transport_pubkey_hex": transport_pubkey_hex,
                "identity_pubkey_hex": identity_pubkey_hex,
                "transport_pubkey_sig_hex": transport_pubkey_sig_hex,
            }),
        )
    }

    fn verify_peer_pss_transport_sig(
        &self,
        peer_node_id: u16,
        pk_hex: &str,
        sig_hex: Option<&str>,
    ) -> Result<(), String> {
        let pinned_pk = {
            let guard = self
                .pss_peer_identities
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if guard.is_empty() {
                return Err(
                    "MONARCH_PSS_PEER_IDENTITIES must be configured for P-256 PSS peer transport key verification"
                        .to_string(),
                );
            }
            guard.get(&peer_node_id).copied()
        };
        let Some(identity_pk) = pinned_pk else {
            return Err(format!(
                "missing pinned PSS identity pubkey for peer node_id {peer_node_id}"
            ));
        };
        let Some(sig_raw) = sig_hex.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(format!(
                "missing transport_pubkey_sig_hex for peer node_id {peer_node_id}"
            ));
        };
        let sig_bytes = HEXLOWER_PERMISSIVE
            .decode(sig_raw.as_bytes())
            .map_err(|_| "invalid transport_pubkey_sig_hex".to_string())?;
        if sig_bytes.len() != 64 {
            return Err("transport_pubkey_sig_hex must be 64 bytes".to_string());
        }
        let payload = canonical_p256_pss_transport_payload(pk_hex);
        UnparsedPublicKey::new(&ED25519, &identity_pk)
            .verify(payload.as_bytes(), &sig_bytes)
            .map_err(|_| format!("invalid PSS transport pubkey signature for node {peer_node_id}"))
    }

    fn flush_in_flight_for_key(&self, key_id: &str) {
        self.r1_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, v| v.key_id != key_id);
        self.r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, v| v.key_id != key_id);
        self.r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, v| v.key_id != key_id);
        self.presign_r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, v| v.key_id != key_id);
        self.presign_r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, v| v.key_id != key_id);
        self.presigs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, v| v.key_id != key_id);
    }

    pub fn quarantine_peer(&self, peer_key: &str, duration: Duration) {
        let mut q = self
            .quarantined_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        q.retain(|_, until| *until > now);
        if q.len() < MAX_TRACKED_PEER_LIMITERS {
            q.insert(peer_key.to_string(), now + duration);
        }
    }

    pub fn is_peer_quarantined(&self, peer_key: &str) -> bool {
        let mut q = self
            .quarantined_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        q.retain(|_, until| *until > now);
        q.get(peer_key).is_some_and(|until| *until > now)
    }

    fn check_peer_access_and_rate_limit(
        &self,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
        requester_node_id: Option<&str>,
    ) -> Result<Option<String>, (u16, JsonValue)> {
        let attested_id = attested_peer.map(canonical_attested_peer_id);
        if !peer_is_control {
            if let Some(ref pid) = attested_id {
                if self.is_peer_quarantined(pid) {
                    return Err((
                        403,
                        json!({ "error": "attested peer is quarantined due to protocol violation" }),
                    ));
                }
                if let Some(req_id) = requester_node_id {
                    let mut bindings = self
                        .attested_requester_bindings
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(bound) = bindings.get(pid) {
                        if bound != req_id {
                            return Err((
                                403,
                                json!({ "error": "requester_node_id does not match attested RA peer binding" }),
                            ));
                        }
                    } else if bindings.len() < MAX_TRACKED_PEER_LIMITERS {
                        bindings.insert(pid.clone(), req_id.to_string());
                    }
                }
            } else if let Some(req_id) = requester_node_id
                && self.is_peer_quarantined(req_id)
            {
                return Err((
                    403,
                    json!({ "error": "peer is quarantined due to protocol violation" }),
                ));
            }
        }

        if !self.rate_limiter.try_acquire(1) {
            return Err((429, json!({ "error": "rate limit exceeded" })));
        }

        if !peer_is_control {
            let bucket_key = attested_id
                .as_deref()
                .or(requester_node_id)
                .unwrap_or("unattributed");
            let mut map = self
                .per_peer_rate_limiters
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !map.contains_key(bucket_key) && map.len() >= MAX_TRACKED_PEER_LIMITERS {
                return Err((429, json!({ "error": "too many concurrent p256 peers" })));
            }
            let bucket = map
                .entry(bucket_key.to_string())
                .or_insert_with(|| BlindTokenBucket::new(self.per_peer_rps, self.per_peer_burst));
            if !bucket.try_acquire(1) {
                return Err((429, json!({ "error": "per-peer rate limit exceeded" })));
            }
        }

        Ok(attested_id)
    }

    fn verify_session_owner(
        peer_is_control: bool,
        expected_attested: Option<&str>,
        actual_attested: Option<&str>,
        expected_requester: Option<&str>,
        actual_requester: Option<&str>,
        allow_omitted_requester: bool,
    ) -> Result<(), (u16, JsonValue)> {
        if peer_is_control {
            return Ok(());
        }
        if (expected_attested.is_some() || actual_attested.is_some())
            && expected_attested != actual_attested
        {
            return Err((
                403,
                json!({ "error": "attested RA peer identity does not match session owner" }),
            ));
        }
        let requester_mismatch = if allow_omitted_requester {
            actual_requester.is_some()
                && expected_requester.is_some()
                && expected_requester != actual_requester
        } else {
            (expected_requester.is_some() || actual_requester.is_some())
                && expected_requester != actual_requester
        };
        if requester_mismatch {
            return Err((
                403,
                json!({ "error": "requester_node_id does not match session owner" }),
            ));
        }
        Ok(())
    }

    fn insert_presig_bounded(
        &self,
        presig_id: [u8; 16],
        entry: StoredP256Presig,
    ) -> Result<(), (u16, JsonValue)> {
        let now = Instant::now();
        let mut map = self.presigs.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_PRESIG_TTL);
        let owner = entry.owner_bucket().to_string();
        let per_owner_key_count = map
            .values()
            .filter(|v| v.key_id == entry.key_id && v.owner_bucket() == owner)
            .count();
        if per_owner_key_count >= MAX_PENDING_P256_PRESIGS_PER_PEER_KEY {
            return Err((
                429,
                json!({ "error": "per-peer p256 presignature pool quota exceeded" }),
            ));
        }
        if map.len() >= MAX_PENDING_P256_PRESIGS {
            return Err((503, json!({ "error": "p256 presignature table full" })));
        }
        map.insert(presig_id, entry);
        Ok(())
    }

    pub fn unseal_token(&self, token: &str) -> Result<(String, u16, u16, u16, String), String> {
        let parsed = parse_p256_share_token(token)?;
        let node_id = parsed.key_share.node_id;
        let threshold = parsed.key_share.threshold;
        let max_signers = parsed.key_share.max_signers;
        let group_pk_hex = HEXLOWER.encode(parsed.key_share.group_pubkey());
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        if !keys.contains_key(&parsed.key_id) && keys.len() >= MAX_P256_KEYS {
            return Err("maximum P-256 key slots reached".to_string());
        }
        keys.insert(parsed.key_id.clone(), Arc::new(parsed.key_share));
        let mut epochs = self.key_epochs.write().unwrap_or_else(|e| e.into_inner());
        epochs.entry(parsed.key_id.clone()).or_insert(1);
        self.pss_proposals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(k, _), _| k != &parsed.key_id);
        Ok((parsed.key_id, node_id, threshold, max_signers, group_pk_hex))
    }

    pub fn loaded_key_summaries(&self) -> Vec<JsonValue> {
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let epochs = self.key_epochs.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<(String, JsonValue)> = keys
            .iter()
            .map(|(kid, k)| {
                let spki = build_p256_spki_der(k.group_pubkey());
                let epoch = epochs.get(kid).copied().unwrap_or(1);
                (
                    kid.clone(),
                    json!({
                        "key_id": kid,
                        "node_id": k.node_id,
                        "threshold": k.threshold,
                        "max_signers": k.max_signers,
                        "pss_epoch": epoch,
                        "group_pubkey_hex": HEXLOWER.encode(k.group_pubkey()),
                        "spki_sha256_hex": HEXLOWER.encode(&Sha256::digest(&spki)),
                    }),
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.into_iter().map(|(_, v)| v).collect()
    }

    pub fn handle_list_keys(&self) -> (u16, JsonValue) {
        (
            200,
            json!({ "ok": true, "keys": self.loaded_key_summaries() }),
        )
    }

    /// Computes the deterministically tweaked P-256 public key and DER SPKI for a
    /// customer `(key_id, tweak_domain, tweak_epoch)` tuple (`Q_domain = Q_group + t * G`).
    pub fn handle_tweaked_pubkey(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            tweak_domain: String,
            tweak_epoch: u64,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 tweaked-pubkey" }),
                );
            }
        };
        let key_id = req.key_id.trim();
        let norm_domain = match normalize_and_validate_tweak_domain(&req.tweak_domain) {
            Ok(d) => d,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid tweak_domain (must be a valid RFC 1123 DNS hostname)" }),
                );
            }
        };
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let tweak = derive_customer_tls_tweak(&norm_domain, req.tweak_epoch);
        let tweaked_pk = match tweak_p256_pubkey_uncompressed(key.group_pubkey(), &tweak) {
            Ok(pk) => pk,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let spki = build_p256_spki_der(&tweaked_pk);
        (
            200,
            json!({
                "ok": true,
                "key_id": key_id,
                "tweak_domain": norm_domain,
                "tweak_epoch": req.tweak_epoch,
                "tweak_scalar_hex": HEXLOWER.encode(&tweak.to_be_bytes()),
                "tweaked_pubkey_hex": HEXLOWER.encode(&tweaked_pk),
                "spki_der_b64": BASE64.encode(&spki),
                "spki_sha256_hex": HEXLOWER.encode(&Sha256::digest(&spki)),
            }),
        )
    }

    pub fn handle_unseal(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (
                403,
                json!({ "error": "p256 unseal requires control/admin privileges" }),
            );
        }
        #[derive(Deserialize)]
        struct Req {
            token: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for p256 unseal" })),
        };
        match self.unseal_token(&req.token) {
            Ok((key_id, node_id, threshold, max_signers, group_pubkey_hex)) => (
                200,
                json!({
                    "ok": true,
                    "key_id": key_id,
                    "node_id": node_id,
                    "threshold": threshold,
                    "max_signers": max_signers,
                    "group_pubkey_hex": group_pubkey_hex,
                }),
            ),
            Err(e) => (400, json!({ "error": e })),
        }
    }

    /// Immediately wipes all loaded P-256 shares and presignature sessions from RAM.
    pub fn seal_all(&self) {
        self.keys.write().unwrap_or_else(|e| e.into_inner()).clear();
        self.pss_proposals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.r1_b.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.r2_a.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.r3_b.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.presign_r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.presign_r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.presigs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn handle_seal(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (
                403,
                json!({ "error": "p256 seal requires control/admin privileges" }),
            );
        }
        #[derive(Deserialize, Default)]
        struct Req {
            #[serde(default)]
            key_id: Option<String>,
        }
        let req: Req = serde_json::from_slice(body).unwrap_or_default();
        zeroize_with_fence(body);
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        if let Some(kid) = req
            .key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            keys.remove(kid);
        } else {
            keys.clear();
        }
        self.r1_b.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.r2_a.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.r3_b.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.presign_r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.presign_r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.presigs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        (200, json!({ "ok": true }))
    }

    /// Step 1 (`POST /api/v1/p256/sign/r1`, executed on Party B):
    /// generates ephemeral signing nonce `k_B` + Base-OT sender state.
    pub fn handle_sign_r1(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r1" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let key_id = req.key_id.trim();
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };

        let mut session_id = [0u8; 16];
        if getrandom::fill(&mut session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let nonce = match P256ThresholdNonce::generate() {
            Ok(n) => n,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let r_point = nonce.pub_point;
        let (base_ot, s_bytes) = match BaseOtSender::start() {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let now = Instant::now();
        let mut map = self.r1_b.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 signing session table full" }));
        }
        map.insert(
            session_id,
            PendingR1B {
                key_id: key_id.to_string(),
                requester_node_id: verified_requester,
                attested_peer_id,
                nonce,
                base_ot,
                created_at: now,
            },
        );
        (
            200,
            json!({
                "ok": true,
                "node_id": key.node_id,
                "session_id": HEXLOWER.encode(&session_id),
                "r_point_b64": BASE64.encode(&r_point),
                "base_ot_sender_b64": BASE64.encode(&s_bytes),
            }),
        )
    }

    /// Step 2 (`POST /api/v1/p256/sign/r2`, executed on Party A):
    /// generates Party A's nonce `k_A`, validates preimage policy,
    /// computes `x_in`, runs Base-OT receiver response -> `IknpSender`, stores
    /// `(r_be, x_in, check_bases, session_ctx, iknp_s)` for Step 4, and returns
    /// `(r_point_b64, base_ot_reply_b64)`.
    pub fn handle_sign_r2(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            peer_node_id: u16,
            peer_r_point_b64: String,
            base_ot_sender_b64: String,
            message_b64: String,
            #[serde(default)]
            purpose: Option<String>,
            #[serde(default)]
            tweak_domain: Option<String>,
            #[serde(default)]
            tweak_epoch: Option<u64>,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r2" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let key_id = req.key_id.trim();
        let tweak_spec =
            match parse_optional_tweak_spec(req.tweak_domain.as_deref(), req.tweak_epoch) {
                Ok(t) => t,
                Err((status, e)) => return (status, json!({ "error": e })),
            };
        let message = match decode_b64_bounded(&req.message_b64, MAX_P256_MESSAGE_BYTES) {
            Ok(m) => m,
            Err(e) => return (400, json!({ "error": e })),
        };
        let peer_r: [u8; 65] = match decode_b64_fixed(&req.peer_r_point_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let (tweak_scalar, effective_pubkey) = match tweak_spec {
            Some(ts) => {
                if !is_tls_p256_key_id(key_id) {
                    return (
                        400,
                        json!({ "error": "customer TLS tweaks are only permitted on TLS keys" }),
                    );
                }
                match tweak_p256_pubkey_uncompressed(key.group_pubkey(), &ts.scalar) {
                    Ok(pk) => (Some(ts.scalar), pk),
                    Err(e) => return (500, json!({ "error": e.to_string() })),
                }
            }
            None => (None, *key.group_pubkey()),
        };
        if let Err((status, e)) = self.validate_signing_preimage(
            key_id,
            &message,
            req.purpose.as_deref(),
            &effective_pubkey,
            peer_is_control,
        ) {
            return (status, json!({ "error": e }));
        }
        let s_bytes: [u8; 32] = match decode_b64_fixed(&req.base_ot_sender_b64) {
            Ok(s) => s,
            Err(e) => return (400, json!({ "error": e })),
        };

        let add_key = match key.to_additive_2of2(PartyId::A, req.peer_node_id) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let nonce_a = match P256ThresholdNonce::generate() {
            Ok(n) => n,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let r_point_a = nonce_a.pub_point;
        let r1_pt = match P256Point::from_uncompressed_bytes(&r_point_a) {
            Ok(p) => p,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let msg_hash: [u8; 32] = Sha256::digest(&message).into();
        let (r_be, x_in) =
            match nonce_a.prepare_mta_inputs_with_tweak(&add_key, &peer_r, &msg_hash, tweak_scalar)
            {
                Ok(v) => v,
                Err(e) => return (500, json!({ "error": e.to_string() })),
            };
        let session_ctx = build_dkls_sign_session_ctx(
            key_id,
            key.node_id,
            req.peer_node_id,
            &r_point_a,
            &peer_r,
            &r_be,
            &msg_hash,
            tweak_scalar,
        );

        let mut delta = Zeroizing::new([0u8; 16]);
        if getrandom::fill(&mut *delta).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let (base_r_keys, r_pts) = match base_ot_receiver_respond(&s_bytes, *delta) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let iknp_s = IknpSender::from_base_receiver(base_r_keys);

        let mut reply_flat = Vec::with_capacity(IKNP_KAPPA * 32);
        for pt in &r_pts {
            reply_flat.extend_from_slice(pt);
        }

        let mut session_id = [0u8; 16];
        if getrandom::fill(&mut session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        let mut map = self.r2_a.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 signing session table full" }));
        }
        map.insert(
            session_id,
            PendingR2A {
                key_id: key_id.to_string(),
                r_be,
                x_in,
                check_bases: [r1_pt, r1_pt],
                session_ctx,
                iknp_s,
                requester_node_id: verified_requester,
                attested_peer_id,
                created_at: now,
            },
        );
        (
            200,
            json!({
                "ok": true,
                "node_id": key.node_id,
                "session_id": HEXLOWER.encode(&session_id),
                "r_point_b64": BASE64.encode(&r_point_a),
                "base_ot_reply_b64": BASE64.encode(&reply_flat),
            }),
        )
    }

    /// Step 3 (`POST /api/v1/p256/sign/r3`, executed on Party B):
    /// atomically consumes Step-1 state, enforces preimage policy, binds DKLS18/19
    /// EC check points to the policy-validated `(msg_hash, tweak)`, runs Base-OT +
    /// gadget-blinded IKNP receiver extension on `y_in`, stores Step-5 state, and
    /// returns `iknp_matrix_b64`.
    pub fn handle_sign_r3(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            key_id: String,
            peer_node_id: u16,
            peer_r_point_b64: String,
            base_ot_reply_b64: String,
            message_b64: String,
            #[serde(default)]
            purpose: Option<String>,
            #[serde(default)]
            tweak_domain: Option<String>,
            #[serde(default)]
            tweak_epoch: Option<u64>,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r3" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let tweak_spec =
            match parse_optional_tweak_spec(req.tweak_domain.as_deref(), req.tweak_epoch) {
                Ok(t) => t,
                Err((status, e)) => return (status, json!({ "error": e })),
            };
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let message = match decode_b64_bounded(&req.message_b64, MAX_P256_MESSAGE_BYTES) {
            Ok(m) => m,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key_id = req.key_id.trim();
        let pending = {
            let mut map = self.r1_b.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&session_id)
        };
        let Some(pending) = pending else {
            return (
                400,
                json!({ "error": "unknown or expired p256 r1 session" }),
            );
        };
        if pending.created_at.elapsed() >= P256_SESSION_TTL || pending.key_id != key_id {
            return (
                400,
                json!({ "error": "expired or mismatched p256 r1 session" }),
            );
        }
        if let Err(resp) = Self::verify_session_owner(
            peer_is_control,
            pending.attested_peer_id.as_deref(),
            attested_peer_id.as_deref(),
            pending.requester_node_id.as_deref(),
            verified_requester.as_deref(),
            false,
        ) {
            return resp;
        }
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(&pending.key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let (tweak_scalar, effective_pubkey) = match tweak_spec {
            Some(ts) => {
                if !is_tls_p256_key_id(key_id) {
                    return (
                        400,
                        json!({ "error": "customer TLS tweaks are only permitted on TLS keys" }),
                    );
                }
                match tweak_p256_pubkey_uncompressed(key.group_pubkey(), &ts.scalar) {
                    Ok(pk) => (Some(ts.scalar), pk),
                    Err(e) => return (500, json!({ "error": e.to_string() })),
                }
            }
            None => (None, *key.group_pubkey()),
        };
        if let Err((status, e)) = self.validate_signing_preimage(
            key_id,
            &message,
            req.purpose.as_deref(),
            &effective_pubkey,
            peer_is_control,
        ) {
            return (status, json!({ "error": e }));
        }
        let peer_r: [u8; 65] = match decode_b64_fixed(&req.peer_r_point_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let reply_raw = match decode_b64_bounded(&req.base_ot_reply_b64, IKNP_KAPPA * 32 + 4) {
            Ok(b) if b.len() == IKNP_KAPPA * 32 => b,
            _ => return (400, json!({ "error": "invalid base_ot_reply_b64 length" })),
        };
        let mut r_pts = [[0u8; 32]; IKNP_KAPPA];
        for (i, slot) in r_pts.iter_mut().enumerate() {
            slot.copy_from_slice(&reply_raw[i * 32..(i + 1) * 32]);
        }

        let add_key = match key.to_additive_2of2(PartyId::B, req.peer_node_id) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let own_r_point = pending.nonce.pub_point;
        let msg_hash: [u8; 32] = Sha256::digest(&message).into();
        let (r_be, y_in) = match pending.nonce.prepare_mta_inputs_with_tweak(
            &add_key,
            &peer_r,
            &msg_hash,
            tweak_scalar,
        ) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let session_ctx = build_dkls_sign_session_ctx(
            key_id,
            req.peer_node_id,
            key.node_id,
            &peer_r,
            &own_r_point,
            &r_be,
            &msg_hash,
            tweak_scalar,
        );
        let (check_bases, expected_x_pts) = match dkls_p256_signing_check_points_with_tweak(
            &peer_r,
            add_key.peer_pubkey(),
            &r_be,
            &msg_hash,
            tweak_scalar,
        ) {
            Ok(v) => v,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let base_s_keys = match pending.base_ot.finish(&r_pts) {
            Ok(k) => k,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let mut iknp_r = IknpReceiver::from_base_sender(base_s_keys);
        let encoding = match dkls_mta_p256_prepare_choices(&y_in, &session_ctx) {
            Ok(enc) => enc,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let (mat, r_batch) = match iknp_r.extend(&encoding.choice_bits, P256_MTA_TOTAL_OTS) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };

        let mut next_session_id = [0u8; 16];
        if getrandom::fill(&mut next_session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        let mut map = self.r3_b.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 signing session table full" }));
        }
        map.insert(
            next_session_id,
            PendingR3B {
                key_id: pending.key_id,
                r_be,
                encoding,
                check_bases,
                expected_x_pts,
                session_ctx,
                r_batch,
                requester_node_id: verified_requester.or(pending.requester_node_id),
                attested_peer_id: attested_peer_id.or(pending.attested_peer_id),
                created_at: now,
            },
        );
        let mut mat_bytes = Vec::with_capacity(12 + mat.u_columns.len());
        mat_bytes.extend_from_slice(&mat.batch_id.to_le_bytes());
        mat_bytes.extend_from_slice(&(mat.num_ots as u32).to_le_bytes());
        mat_bytes.extend_from_slice(&mat.u_columns);
        (
            200,
            json!({
                "ok": true,
                "session_id": HEXLOWER.encode(&next_session_id),
                "iknp_matrix_b64": BASE64.encode(&mat_bytes),
            }),
        )
    }

    /// Step 4 (`POST /api/v1/p256/sign/r4`, executed on Party A):
    /// atomically consumes Step-2 state, processes `iknp_matrix_b64`, runs
    /// maliciously-secure DKLS18/19 `dkls_mta_p256_sender`, and returns
    /// `(r_hex, s_share_hex, dkls_proof_b64)`.
    pub fn handle_sign_r4(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            iknp_matrix_b64: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r4" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let mat_raw = match decode_b64_bounded(&req.iknp_matrix_b64, 64 * 1024) {
            Ok(b) if b.len() >= 12 => b,
            _ => return (400, json!({ "error": "invalid IKNP matrix" })),
        };
        let mut pending = match self
            .r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            Some(p) if p.created_at.elapsed() < P256_SESSION_TTL => p,
            _ => {
                return (
                    400,
                    json!({ "error": "unknown or expired p256 r2 session" }),
                );
            }
        };
        if let Err(resp) = Self::verify_session_owner(
            peer_is_control,
            pending.attested_peer_id.as_deref(),
            attested_peer_id.as_deref(),
            pending.requester_node_id.as_deref(),
            verified_requester.as_deref(),
            true,
        ) {
            return resp;
        }
        let batch_id = u64::from_le_bytes(mat_raw[0..8].try_into().unwrap());
        let num_ots = u32::from_le_bytes(mat_raw[8..12].try_into().unwrap()) as usize;
        if num_ots != P256_MTA_TOTAL_OTS {
            return (400, json!({ "error": "invalid IKNP matrix num_ots" }));
        }
        let mat = IknpExtMatrix {
            batch_id,
            num_ots,
            u_columns: mat_raw[12..].to_vec(),
        };
        let s_batch = match pending.iknp_s.process_matrix(&mat) {
            Ok(b) => b,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let (alpha, proof) = match dkls_mta_p256_sender(
            &pending.x_in,
            &pending.check_bases,
            &pending.session_ctx,
            &s_batch,
        ) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let proof_bytes = match proof.to_bytes() {
            Ok(b) => b,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let s1 = alpha[0].add(alpha[1]);
        (
            200,
            json!({
                "ok": true,
                "r_hex": HEXLOWER.encode(&pending.r_be),
                "s_share_hex": HEXLOWER.encode(&s1.to_be_bytes()),
                "dkls_proof_b64": BASE64.encode(&proof_bytes),
            }),
        )
    }

    /// Step 5 (`POST /api/v1/p256/sign/r5`, executed on Party B):
    /// atomically consumes Step-3 state, verifies the DKLS18/19 EC input consistency
    /// and per-OT algebraic consistency proofs via `dkls_mta_p256_receiver`, and
    /// returns `(r_hex, s_share_hex)`.
    pub fn handle_sign_r5(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            dkls_proof_b64: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r5" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let expected_len = DklsMtaSenderProof::encoded_len(2);
        let proof_raw = match decode_b64_bounded(&req.dkls_proof_b64, expected_len + 16) {
            Ok(b) if b.len() == expected_len => b,
            _ => return (400, json!({ "error": "invalid dkls_proof_b64 length" })),
        };
        let proof = match DklsMtaSenderProof::from_bytes(&proof_raw, 2) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let pending = match self
            .r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            Some(p) if p.created_at.elapsed() < P256_SESSION_TTL => p,
            _ => {
                return (
                    400,
                    json!({ "error": "unknown or expired p256 r3 session" }),
                );
            }
        };
        if let Err(resp) = Self::verify_session_owner(
            peer_is_control,
            pending.attested_peer_id.as_deref(),
            attested_peer_id.as_deref(),
            pending.requester_node_id.as_deref(),
            verified_requester.as_deref(),
            true,
        ) {
            return resp;
        }
        let beta = match dkls_mta_p256_receiver(
            &pending.encoding,
            &pending.expected_x_pts,
            &pending.check_bases,
            &pending.session_ctx,
            &proof,
            &pending.r_batch,
        ) {
            Ok(v) => v,
            Err(e) => {
                if !peer_is_control
                    && let Some(pid) = attested_peer_id
                        .as_deref()
                        .or(pending.attested_peer_id.as_deref())
                {
                    self.quarantine_peer(pid, PEER_QUARANTINE_DURATION);
                }
                return (400, json!({ "error": e.to_string() }));
            }
        };
        let s2 = beta[0].add(beta[1]);
        (
            200,
            json!({
                "ok": true,
                "r_hex": HEXLOWER.encode(&pending.r_be),
                "s_share_hex": HEXLOWER.encode(&s2.to_be_bytes()),
            }),
        )
    }

    // ------------------------------------------------------------------------
    // Offline-Online P-256 Presignatures (1-RTT Online Signing with DKLS18/19!)
    // ------------------------------------------------------------------------

    /// Offline presign Step 2 (`POST /api/v1/p256/presign/r2`, Party A):
    /// message-independent nonce + Base-OT reply using 3-scalar DKLS18/19 MtA inputs.
    pub fn handle_presign_r2(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            peer_node_id: u16,
            peer_r_point_b64: String,
            base_ot_sender_b64: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/r2" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let key_id = req.key_id.trim().to_string();
        let peer_r: [u8; 65] = match decode_b64_fixed(&req.peer_r_point_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(&key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let s_pub: [u8; 32] = match decode_b64_fixed(&req.base_ot_sender_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let add_key = match key.to_additive_2of2(PartyId::A, req.peer_node_id) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let nonce = match P256ThresholdNonce::generate() {
            Ok(n) => n,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let r_point_a = nonce.pub_point;
        let r1_pt = match P256Point::from_uncompressed_bytes(&r_point_a) {
            Ok(p) => p,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let (r_be, x_in) = match nonce.prepare_presign_mta_inputs(&add_key, &peer_r) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let session_ctx = build_dkls_presign_session_ctx(
            &key_id,
            key.node_id,
            req.peer_node_id,
            &r_point_a,
            &peer_r,
            &r_be,
        );
        let mut delta = Zeroizing::new([0u8; 16]);
        if getrandom::fill(&mut *delta).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let (base_r_keys, r_pts) = match base_ot_receiver_respond(&s_pub, *delta) {
            Ok(v) => v,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let iknp_s = IknpSender::from_base_receiver(base_r_keys);
        let mut reply_flat = Vec::with_capacity(IKNP_KAPPA * 32);
        for pt in &r_pts {
            reply_flat.extend_from_slice(pt);
        }
        let mut session_id = [0u8; 16];
        if getrandom::fill(&mut session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        let mut map = self.presign_r2_a.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 presign r2 table full" }));
        }
        map.insert(
            session_id,
            PendingPresignR2A {
                key_id,
                r_be,
                x_in,
                check_bases: [r1_pt, r1_pt, r1_pt],
                session_ctx,
                iknp_s,
                requester_node_id: verified_requester,
                attested_peer_id,
                created_at: now,
            },
        );
        (
            200,
            json!({
                "ok": true,
                "node_id": key.node_id,
                "session_id": HEXLOWER.encode(&session_id),
                "r_point_b64": BASE64.encode(&r_point_a),
                "base_ot_reply_b64": BASE64.encode(&reply_flat),
            }),
        )
    }

    /// Offline presign Step 3 (`POST /api/v1/p256/presign/r3`, Party B).
    pub fn handle_presign_r3(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            key_id: String,
            peer_node_id: u16,
            peer_r_point_b64: String,
            base_ot_reply_b64: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/r3" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key_id = req.key_id.trim();
        let pending = {
            let mut map = self.r1_b.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&session_id)
        };
        let Some(pending) = pending else {
            return (
                400,
                json!({ "error": "unknown or expired p256 r1 session" }),
            );
        };
        if pending.created_at.elapsed() >= P256_SESSION_TTL || pending.key_id != key_id {
            return (
                400,
                json!({ "error": "expired or mismatched p256 r1 session" }),
            );
        }
        if let Err(resp) = Self::verify_session_owner(
            peer_is_control,
            pending.attested_peer_id.as_deref(),
            attested_peer_id.as_deref(),
            pending.requester_node_id.as_deref(),
            verified_requester.as_deref(),
            false,
        ) {
            return resp;
        }
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(&pending.key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let peer_r: [u8; 65] = match decode_b64_fixed(&req.peer_r_point_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let reply_raw = match decode_b64_bounded(&req.base_ot_reply_b64, IKNP_KAPPA * 32 + 4) {
            Ok(b) if b.len() == IKNP_KAPPA * 32 => b,
            _ => return (400, json!({ "error": "invalid base_ot_reply_b64 length" })),
        };
        let mut r_pts = [[0u8; 32]; IKNP_KAPPA];
        for (i, slot) in r_pts.iter_mut().enumerate() {
            slot.copy_from_slice(&reply_raw[i * 32..(i + 1) * 32]);
        }
        let add_key = match key.to_additive_2of2(PartyId::B, req.peer_node_id) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let own_r_point = pending.nonce.pub_point;
        let (r_be, y_in) = match pending.nonce.prepare_presign_mta_inputs(&add_key, &peer_r) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let session_ctx = build_dkls_presign_session_ctx(
            key_id,
            req.peer_node_id,
            key.node_id,
            &peer_r,
            &own_r_point,
            &r_be,
        );
        let (check_bases, expected_x_pts) =
            match dkls_p256_presign_check_points(&peer_r, add_key.peer_pubkey()) {
                Ok(v) => v,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
        let base_s_keys = match pending.base_ot.finish(&r_pts) {
            Ok(k) => k,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let mut iknp_r = IknpReceiver::from_base_sender(base_s_keys);
        let encoding = match dkls_mta_p256_prepare_choices(&y_in, &session_ctx) {
            Ok(enc) => enc,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let (mat, r_batch) = match iknp_r.extend(&encoding.choice_bits, P256_PRESIG_MTA_TOTAL_OTS) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let mut next_session_id = [0u8; 16];
        if getrandom::fill(&mut next_session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        let mut map = self.presign_r3_b.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 presign r3 table full" }));
        }
        map.insert(
            next_session_id,
            PendingPresignR3B {
                key_id: pending.key_id,
                r_be,
                encoding,
                check_bases,
                expected_x_pts,
                session_ctx,
                r_batch,
                requester_node_id: verified_requester.or(pending.requester_node_id),
                attested_peer_id: attested_peer_id.or(pending.attested_peer_id),
                created_at: now,
            },
        );
        let mut mat_bytes = Vec::with_capacity(12 + mat.u_columns.len());
        mat_bytes.extend_from_slice(&mat.batch_id.to_le_bytes());
        mat_bytes.extend_from_slice(&(mat.num_ots as u32).to_le_bytes());
        mat_bytes.extend_from_slice(&mat.u_columns);
        (
            200,
            json!({
                "ok": true,
                "session_id": HEXLOWER.encode(&next_session_id),
                "iknp_matrix_b64": BASE64.encode(&mat_bytes),
            }),
        )
    }

    /// Offline presign Step 4 (`POST /api/v1/p256/presign/r4`, Party A):
    /// runs DKLS18/19 checked MtA sender, stores `(r_be, alpha_a, beta_a)` in RAM,
    /// and returns `(presig_id, r_hex, dkls_proof_b64)`.
    pub fn handle_presign_r4(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            iknp_matrix_b64: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/r4" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let mat_raw = match decode_b64_bounded(&req.iknp_matrix_b64, 64 * 1024) {
            Ok(b) if b.len() >= 12 => b,
            _ => return (400, json!({ "error": "invalid IKNP matrix" })),
        };
        let mut pending = match self
            .presign_r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            Some(p) if p.created_at.elapsed() < P256_SESSION_TTL => p,
            _ => {
                return (
                    400,
                    json!({ "error": "unknown or expired p256 presign r2 session" }),
                );
            }
        };
        if let Err(resp) = Self::verify_session_owner(
            peer_is_control,
            pending.attested_peer_id.as_deref(),
            attested_peer_id.as_deref(),
            pending.requester_node_id.as_deref(),
            verified_requester.as_deref(),
            true,
        ) {
            return resp;
        }
        let batch_id = u64::from_le_bytes(mat_raw[0..8].try_into().unwrap());
        let num_ots = u32::from_le_bytes(mat_raw[8..12].try_into().unwrap()) as usize;
        if num_ots != P256_PRESIG_MTA_TOTAL_OTS {
            return (
                400,
                json!({ "error": "invalid presign IKNP matrix num_ots" }),
            );
        }
        let mat = IknpExtMatrix {
            batch_id,
            num_ots,
            u_columns: mat_raw[12..].to_vec(),
        };
        let s_batch = match pending.iknp_s.process_matrix(&mat) {
            Ok(b) => b,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let (a_shares, proof) = match dkls_mta_p256_sender(
            &pending.x_in,
            &pending.check_bases,
            &pending.session_ctx,
            &s_batch,
        ) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let proof_bytes = match proof.to_bytes() {
            Ok(b) => b,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let alpha_a = a_shares[0];
        let beta_a = a_shares[1].add(a_shares[2]);
        let mut presig_id = [0u8; 16];
        if getrandom::fill(&mut presig_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let entry = StoredP256Presig {
            key_id: pending.key_id,
            requester_node_id: pending.requester_node_id,
            attested_peer_id: pending.attested_peer_id.or(attested_peer_id),
            r_be: pending.r_be,
            alpha: alpha_a,
            beta: beta_a,
            created_at: Instant::now(),
        };
        if let Err(resp) = self.insert_presig_bounded(presig_id, entry) {
            return resp;
        }
        (
            200,
            json!({
                "ok": true,
                "presig_id": HEXLOWER.encode(&presig_id),
                "r_hex": HEXLOWER.encode(&pending.r_be),
                "dkls_proof_b64": BASE64.encode(&proof_bytes),
            }),
        )
    }

    /// Offline presign Step 5 (`POST /api/v1/p256/presign/r5`, Party B):
    /// verifies DKLS18/19 EC input consistency + per-OT algebraic proof via
    /// `dkls_mta_p256_receiver`, stores `(r_be, alpha_b, beta_b)` in RAM, and
    /// returns `(presig_id, r_hex)`.
    pub fn handle_presign_r5(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            dkls_proof_b64: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/r5" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let expected_len = DklsMtaSenderProof::encoded_len(3);
        let proof_raw = match decode_b64_bounded(&req.dkls_proof_b64, expected_len + 16) {
            Ok(b) if b.len() == expected_len => b,
            _ => {
                return (
                    400,
                    json!({ "error": "invalid presign dkls_proof_b64 length" }),
                );
            }
        };
        let proof = match DklsMtaSenderProof::from_bytes(&proof_raw, 3) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let pending = match self
            .presign_r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            Some(p) if p.created_at.elapsed() < P256_SESSION_TTL => p,
            _ => {
                return (
                    400,
                    json!({ "error": "unknown or expired p256 presign r3 session" }),
                );
            }
        };
        if let Err(resp) = Self::verify_session_owner(
            peer_is_control,
            pending.attested_peer_id.as_deref(),
            attested_peer_id.as_deref(),
            pending.requester_node_id.as_deref(),
            verified_requester.as_deref(),
            true,
        ) {
            return resp;
        }
        let b_shares = match dkls_mta_p256_receiver(
            &pending.encoding,
            &pending.expected_x_pts,
            &pending.check_bases,
            &pending.session_ctx,
            &proof,
            &pending.r_batch,
        ) {
            Ok(v) => v,
            Err(e) => {
                if !peer_is_control
                    && let Some(pid) = attested_peer_id
                        .as_deref()
                        .or(pending.attested_peer_id.as_deref())
                {
                    self.quarantine_peer(pid, PEER_QUARANTINE_DURATION);
                }
                return (400, json!({ "error": e.to_string() }));
            }
        };
        let alpha_b = b_shares[0];
        let beta_b = b_shares[1].add(b_shares[2]);
        let mut presig_id = [0u8; 16];
        if getrandom::fill(&mut presig_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let entry = StoredP256Presig {
            key_id: pending.key_id,
            requester_node_id: pending.requester_node_id,
            attested_peer_id: pending.attested_peer_id.or(attested_peer_id),
            r_be: pending.r_be,
            alpha: alpha_b,
            beta: beta_b,
            created_at: Instant::now(),
        };
        if let Err(resp) = self.insert_presig_bounded(presig_id, entry) {
            return resp;
        }
        (
            200,
            json!({
                "ok": true,
                "presig_id": HEXLOWER.encode(&presig_id),
                "r_hex": HEXLOWER.encode(&pending.r_be),
            }),
        )
    }

    /// Online 1-RTT signing (`POST /api/v1/p256/presign/sign`, executed in parallel on Party A & B):
    /// enforces RFC 8446 preimage policy, atomically consumes `presig_id`,
    /// and returns `s_share = alpha * (H(msg) + r * t) + r * beta (mod n)`.
    pub fn handle_presign_sign(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            presig_id: String,
            key_id: String,
            message_b64: String,
            #[serde(default)]
            purpose: Option<String>,
            #[serde(default)]
            tweak_domain: Option<String>,
            #[serde(default)]
            tweak_epoch: Option<u64>,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/sign" }),
                );
            }
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let attested_peer_id = match self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let tweak_spec =
            match parse_optional_tweak_spec(req.tweak_domain.as_deref(), req.tweak_epoch) {
                Ok(t) => t,
                Err((status, e)) => return (status, json!({ "error": e })),
            };
        let presig_id = match decode_hex_16(&req.presig_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key_id = req.key_id.trim();
        let message = match decode_b64_bounded(&req.message_b64, MAX_P256_MESSAGE_BYTES) {
            Ok(m) => m,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let (tweak_scalar, effective_pubkey) = match tweak_spec {
            Some(ts) => {
                if !is_tls_p256_key_id(key_id) {
                    return (
                        400,
                        json!({ "error": "customer TLS tweaks are only permitted on TLS keys" }),
                    );
                }
                match tweak_p256_pubkey_uncompressed(key.group_pubkey(), &ts.scalar) {
                    Ok(pk) => (Some(ts.scalar), pk),
                    Err(e) => return (500, json!({ "error": e.to_string() })),
                }
            }
            None => (None, *key.group_pubkey()),
        };
        if let Err((status, e)) = self.validate_signing_preimage(
            key_id,
            &message,
            req.purpose.as_deref(),
            &effective_pubkey,
            peer_is_control,
        ) {
            return (status, json!({ "error": e }));
        }
        let presig = {
            let mut map = self.presigs.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&presig_id)
        };
        let Some(presig) = presig else {
            return (400, json!({ "error": "unknown or expired p256 presig_id" }));
        };
        if presig.created_at.elapsed() >= P256_PRESIG_TTL || presig.key_id != key_id {
            return (
                400,
                json!({ "error": "expired or mismatched p256 presig_id" }),
            );
        }
        if let Err(resp) = Self::verify_session_owner(
            peer_is_control,
            presig.attested_peer_id.as_deref(),
            attested_peer_id.as_deref(),
            presig.requester_node_id.as_deref(),
            verified_requester.as_deref(),
            false,
        ) {
            return resp;
        }
        let msg_hash: [u8; 32] = Sha256::digest(&message).into();
        let z = P256Scalar::from_be_bytes_mod_n(&msg_hash);
        let r = P256Scalar::from_be_bytes_mod_n(&presig.r_be);
        let z_eff = match tweak_scalar {
            Some(t) => z.add(r.mul(t)),
            None => z,
        };
        let s_share = presig.alpha.mul(z_eff).add(r.mul(presig.beta));
        (
            200,
            json!({
                "ok": true,
                "r_hex": HEXLOWER.encode(&presig.r_be),
                "s_share_hex": HEXLOWER.encode(&s_share.to_be_bytes()),
            }),
        )
    }

    /// Computes a Lagrange-weighted partial P-256 ECDH point for Blind Control Plane
    /// origin unsealing. Strictly limited to dedicated sealing key IDs (`origin_seal*`
    /// or `blind_seal*`) so TLS signing keys can never be used as ECDH oracles.
    pub fn handle_ecdh_share(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        attested_peer: Option<&VerifiedPeerIdentity>,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            peer_node_id: u16,
            epk_hex: String,
            #[serde(default)]
            host: Option<String>,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid p256 ecdh-share JSON body" })),
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        if let Err(resp) = self.check_peer_access_and_rate_limit(
            peer_is_control,
            attested_peer,
            verified_requester.as_deref(),
        ) {
            return resp;
        }
        let key_id = req.key_id.trim();
        if !valid_frost_key_id(key_id)
            || !(key_id.starts_with("origin_seal") || key_id.starts_with("blind_seal"))
        {
            return (
                403,
                json!({ "error": "p256 ecdh-share requires a dedicated origin_seal* or blind_seal* key_id" }),
            );
        }
        if let Some(ref h) = req.host
            && normalize_and_validate_tweak_domain(h).is_err()
        {
            return (400, json!({ "error": "invalid host in p256 ecdh-share" }));
        }
        let epk_vec = match HEXLOWER_PERMISSIVE.decode(req.epk_hex.trim().as_bytes()) {
            Ok(v) if v.len() == 65 => v,
            _ => return (400, json!({ "error": "epk_hex must be 65 bytes uncompressed P-256 point" })),
        };
        let mut epk_arr = [0u8; 65];
        epk_arr.copy_from_slice(&epk_vec);

        let key = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (404, json!({ "error": "unknown or sealed p256 key_id" }));
        };
        let epoch = self
            .key_epochs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_id)
            .copied()
            .unwrap_or(1);
        match key.ecdh_partial_share(req.peer_node_id, &epk_arr) {
            Ok(partial) => (
                200,
                json!({
                    "ok": true,
                    "key_id": key_id,
                    "node_id": key.node_id,
                    "pss_epoch": epoch,
                    "partial_point_hex": HEXLOWER.encode(&partial),
                }),
            ),
            Err(e) => (400, json!({ "error": e.to_string() })),
        }
    }

    /// Generates this node's Feldman VSS zero-constant PSS contribution for `key_id`
    /// and encrypts every recipient's delta `g_m(j)` end-to-end with X25519 +
    /// HKDF-SHA256 + XChaCha20-Poly1305 using `peer_transport_pubkeys`.
    pub fn handle_pss_propose(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            peer_transport_pubkeys: HashMap<String, String>,
            #[serde(default)]
            peer_transport_pubkey_sigs: HashMap<String, String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (403, json!({ "error": "p256 pss/propose requires admin control peer" }));
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid p256 pss/propose JSON body (requires key_id and peer_transport_pubkeys)" }),
                );
            }
        };
        let key_id = req.key_id.trim();
        let key = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (404, json!({ "error": "unknown or sealed p256 key_id" }));
        };
        let epoch = self
            .key_epochs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_id)
            .copied()
            .unwrap_or(1);
        let target_epoch = epoch.saturating_add(1);

        let mut peer_pks: BTreeMap<u16, [u8; PSS_TRANSPORT_PK_LEN]> = BTreeMap::new();
        for recv_id in 1..=key.max_signers {
            let id_key = recv_id.to_string();
            let Some(pk_hex) = req.peer_transport_pubkeys.get(&id_key) else {
                return (
                    400,
                    json!({ "error": format!("missing peer_transport_pubkeys entry for node {recv_id}") }),
                );
            };
            if let Err(e) = self.verify_peer_pss_transport_sig(
                recv_id,
                pk_hex,
                req.peer_transport_pubkey_sigs.get(&id_key).map(String::as_str),
            ) {
                return (403, json!({ "error": e }));
            }
            let pk_bytes = match decode_hex_32(pk_hex) {
                Ok(b) => b,
                Err(e) => return (400, json!({ "error": e })),
            };
            peer_pks.insert(recv_id, pk_bytes);
        }

        let cache_key = (key_id.to_string(), target_epoch);
        {
            let proposals = self.pss_proposals.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = proposals.get(&cache_key) {
                if cached.sender_node_id != key.node_id || cached.peer_pks != peer_pks {
                    return (
                        409,
                        json!({ "error": "cached p256 pss proposal peer_transport_pubkeys mismatch for target_epoch" }),
                    );
                }
                return (
                    200,
                    json!({
                        "ok": true,
                        "key_id": key_id,
                        "sender_node_id": cached.sender_node_id,
                        "sender_transport_pubkey_hex": self.pss_transport_pubkey_hex(),
                        "sender_identity_pubkey_hex": self.pss_identity_pubkey_hex(),
                        "sender_transport_pubkey_sig_hex": self.pss_transport_pubkey_sig_hex(),
                        "current_epoch": epoch,
                        "target_epoch": target_epoch,
                        "commitment_hex": HEXLOWER.encode(&cached.commitment),
                        "sealed_deltas": cached.sealed_deltas,
                    }),
                );
            }
        }

        match p256_pss_generate_contribution(key.node_id, key.max_signers) {
            Ok(contrib) => {
                let mut sealed_deltas = serde_json::Map::new();
                for (recv_id, delta) in &contrib.deltas {
                    let Some(recv_pk) = peer_pks.get(recv_id) else {
                        return (500, json!({ "error": "missing recipient transport key" }));
                    };
                    let sealed = match pss_seal_scalar(
                        &self.pss_transport_kp,
                        recv_pk,
                        "p256_pss",
                        key_id,
                        target_epoch,
                        key.node_id,
                        *recv_id,
                        delta,
                    ) {
                        Ok(s) => s,
                        Err(e) => return (400, json!({ "error": e.to_string() })),
                    };
                    sealed_deltas.insert(
                        recv_id.to_string(),
                        JsonValue::String(BASE64.encode(&sealed)),
                    );
                }
                let (ret_commitment, ret_sealed_deltas) = {
                    let mut proposals =
                        self.pss_proposals.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(existing) = proposals.get(&cache_key) {
                        if existing.sender_node_id != key.node_id || existing.peer_pks != peer_pks {
                            return (
                                409,
                                json!({ "error": "cached p256 pss proposal peer_transport_pubkeys mismatch for target_epoch" }),
                            );
                        }
                        (existing.commitment, existing.sealed_deltas.clone())
                    } else {
                        proposals.retain(|(k, _), _| k != key_id);
                        proposals.insert(
                            cache_key,
                            CachedP256PssProposal {
                                sender_node_id: contrib.sender_node_id,
                                peer_pks,
                                commitment: contrib.commitment,
                                sealed_deltas: sealed_deltas.clone(),
                            },
                        );
                        (contrib.commitment, sealed_deltas)
                    }
                };
                (
                    200,
                    json!({
                        "ok": true,
                        "key_id": key_id,
                        "sender_node_id": contrib.sender_node_id,
                        "sender_transport_pubkey_hex": self.pss_transport_pubkey_hex(),
                        "sender_identity_pubkey_hex": self.pss_identity_pubkey_hex(),
                        "sender_transport_pubkey_sig_hex": self.pss_transport_pubkey_sig_hex(),
                        "current_epoch": epoch,
                        "target_epoch": target_epoch,
                        "commitment_hex": HEXLOWER.encode(&ret_commitment),
                        "sealed_deltas": ret_sealed_deltas,
                    }),
                )
            }
            Err(e) => (500, json!({ "error": e.to_string() })),
        }
    }

    /// Decrypts end-to-end sealed Feldman VSS zero-polynomial deltas, rotates this
    /// node's Shamir share in RAM, increments `pss_epoch`, and atomically flushes
    /// ALL in-flight P-256 signing and presignature state for `key_id`.
    pub fn handle_pss_apply(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct SealedDeltaItem {
            sender_node_id: u16,
            sender_transport_pubkey_hex: String,
            #[serde(default)]
            sender_transport_pubkey_sig_hex: Option<String>,
            sealed_delta_b64: String,
            commitment_hex: String,
        }
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            expected_epoch: u64,
            contributions: Vec<SealedDeltaItem>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (403, json!({ "error": "p256 pss/apply requires admin control peer" }));
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid p256 pss/apply JSON body" })),
        };
        let key_id = req.key_id.trim();
        if req.contributions.is_empty() || req.contributions.len() > 16 {
            return (400, json!({ "error": "contributions must contain 1..=16 entries" }));
        }

        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let mut epochs = self.key_epochs.write().unwrap_or_else(|e| e.into_inner());
        let Some(cur_key) = keys.get(key_id).cloned() else {
            return (404, json!({ "error": "unknown or sealed p256 key_id" }));
        };
        let cur_epoch = epochs.get(key_id).copied().unwrap_or(1);
        if req.expected_epoch != cur_epoch {
            return (
                409,
                json!({ "error": "pss epoch mismatch", "current_epoch": cur_epoch }),
            );
        }
        let target_epoch = cur_epoch.saturating_add(1);

        let mut seen_senders = BTreeSet::new();
        let mut decoded = Vec::with_capacity(req.contributions.len());
        let mut self_commitment: Option<[u8; 65]> = None;
        for item in &req.contributions {
            if item.sender_node_id < 1
                || item.sender_node_id > cur_key.max_signers
                || !seen_senders.insert(item.sender_node_id)
            {
                return (
                    400,
                    json!({ "error": "invalid or duplicate sender_node_id in p256 pss/apply" }),
                );
            }
            if let Err(e) = self.verify_peer_pss_transport_sig(
                item.sender_node_id,
                &item.sender_transport_pubkey_hex,
                item.sender_transport_pubkey_sig_hex.as_deref(),
            ) {
                return (403, json!({ "error": e }));
            }
            let sender_pk = match decode_hex_32(&item.sender_transport_pubkey_hex) {
                Ok(pk) => pk,
                Err(e) => return (400, json!({ "error": e })),
            };
            let sealed_raw = match decode_b64_bounded(&item.sealed_delta_b64, PSS_SEALED_SCALAR_LEN + 8) {
                Ok(v) if v.len() == PSS_SEALED_SCALAR_LEN => v,
                _ => return (400, json!({ "error": "invalid sealed_delta_b64 length" })),
            };
            let delta = match pss_open_scalar(
                &self.pss_transport_kp,
                &sender_pk,
                "p256_pss",
                key_id,
                target_epoch,
                item.sender_node_id,
                cur_key.node_id,
                &sealed_raw,
            ) {
                Ok(d) => d,
                Err(_) => {
                    return (
                        400,
                        json!({ "error": "failed to decrypt sealed PSS delta (AAD/tag mismatch)" }),
                    );
                }
            };
            let c_vec = match HEXLOWER_PERMISSIVE.decode(item.commitment_hex.trim().as_bytes()) {
                Ok(v) if v.len() == 65 => v,
                _ => return (400, json!({ "error": "commitment_hex must be 65 bytes" })),
            };
            let mut c_arr = [0u8; 65];
            c_arr.copy_from_slice(&c_vec);
            if item.sender_node_id == cur_key.node_id {
                self_commitment = Some(c_arr);
            }
            decoded.push((*delta, c_arr));
        }

        if seen_senders.len() < cur_key.threshold as usize {
            return (
                400,
                json!({
                    "error": format!(
                        "insufficient p256 pss contributions: got {}, require at least threshold {}",
                        seen_senders.len(),
                        cur_key.threshold
                    )
                }),
            );
        }
        if !seen_senders.contains(&cur_key.node_id) {
            return (
                400,
                json!({ "error": "p256 pss/apply requires this node's own contribution" }),
            );
        }
        {
            let proposals = self.pss_proposals.lock().unwrap_or_else(|e| e.into_inner());
            let Some(cached) = proposals.get(&(key_id.to_string(), target_epoch)) else {
                return (
                    400,
                    json!({ "error": "no cached p256 pss proposal for target_epoch; call pss/propose first" }),
                );
            };
            if cached.sender_node_id != cur_key.node_id
                || self_commitment != Some(cached.commitment)
            {
                return (
                    400,
                    json!({ "error": "local node p256 pss contribution does not match cached proposal commitment" }),
                );
            }
        }

        let rotated = match cur_key.apply_pss_deltas(&decoded) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let group_pk_hex = HEXLOWER.encode(rotated.group_pubkey());
        let node_id = rotated.node_id;
        keys.insert(key_id.to_string(), Arc::new(rotated));
        epochs.insert(key_id.to_string(), target_epoch);
        self.pss_proposals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(k, _), _| k != key_id);
        drop(epochs);
        drop(keys);

        // Atomically flush ALL in-flight P-256 signing & presignature state for this key_id.
        self.flush_in_flight_for_key(key_id);
        (
            200,
            json!({
                "ok": true,
                "key_id": key_id,
                "node_id": node_id,
                "pss_epoch": target_epoch,
                "group_pubkey_hex": group_pk_hex,
            }),
        )
    }

    /// Computes a pairwise-blinded Lagrange recovery partial for a freshly rebooted
    /// peer node and seals it directly to `target_transport_pubkey_hex` so the
    /// coordinator NEVER sees either the blinding scalar or the recovery partial.
    pub fn handle_pss_recover_partial(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            other_live_id: u16,
            other_live_transport_pubkey_hex: String,
            #[serde(default)]
            other_live_transport_pubkey_sig_hex: Option<String>,
            target_node_id: u16,
            target_transport_pubkey_hex: String,
            #[serde(default)]
            target_transport_pubkey_sig_hex: Option<String>,
            recovery_id: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (
                403,
                json!({ "error": "p256 pss/recover-partial requires admin control peer" }),
            );
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid p256 pss/recover-partial JSON body" }),
                );
            }
        };
        let key_id = req.key_id.trim();
        let recovery_id = req.recovery_id.trim();
        if recovery_id.is_empty()
            || recovery_id.len() > 128
            || recovery_id.as_bytes().contains(&0)
        {
            return (400, json!({ "error": "invalid recovery_id" }));
        }
        if let Err(e) = self.verify_peer_pss_transport_sig(
            req.other_live_id,
            &req.other_live_transport_pubkey_hex,
            req.other_live_transport_pubkey_sig_hex.as_deref(),
        ) {
            return (403, json!({ "error": e }));
        }
        if let Err(e) = self.verify_peer_pss_transport_sig(
            req.target_node_id,
            &req.target_transport_pubkey_hex,
            req.target_transport_pubkey_sig_hex.as_deref(),
        ) {
            return (403, json!({ "error": e }));
        }
        let other_pk = match decode_hex_32(&req.other_live_transport_pubkey_hex) {
            Ok(pk) => pk,
            Err(e) => return (400, json!({ "error": e })),
        };
        let target_pk = match decode_hex_32(&req.target_transport_pubkey_hex) {
            Ok(pk) => pk,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (404, json!({ "error": "unknown or sealed p256 key_id" }));
        };
        if req.other_live_id == 0
            || req.other_live_id > key.max_signers
            || req.target_node_id == 0
            || req.target_node_id > key.max_signers
            || req.other_live_id == key.node_id
            || req.target_node_id == key.node_id
            || req.other_live_id == req.target_node_id
        {
            return (
                400,
                json!({ "error": "invalid helper/target node_id combination for pss recovery" }),
            );
        }
        if self
            .consumed_recovery_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(key_id, recovery_id)
        {
            return (
                409,
                json!({ "error": "recovery_id already consumed for this key_id" }),
            );
        }
        let epoch = self
            .key_epochs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_id)
            .copied()
            .unwrap_or(1);

        let (blind_arr, add_blind) = match pss_derive_pairwise_recovery_blind(
            &self.pss_transport_kp,
            &other_pk,
            key_id,
            epoch,
            req.target_node_id,
            key.node_id,
            req.other_live_id,
            recovery_id,
        ) {
            Ok(v) => v,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let partial = match key.pss_recovery_partial(
            req.other_live_id,
            req.target_node_id,
            &blind_arr,
            add_blind,
        ) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let sealed_partial = match pss_seal_scalar_with_session(
            &self.pss_transport_kp,
            &target_pk,
            "p256_pss_recover",
            key_id,
            epoch,
            key.node_id,
            req.target_node_id,
            recovery_id,
            &partial,
        ) {
            Ok(s) => s,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let verifying_share = match key.verifying_share_bytes() {
            Ok(vs) => vs,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        if !self
            .consumed_recovery_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_consume(key_id, recovery_id)
        {
            return (
                409,
                json!({ "error": "recovery_id already consumed for this key_id" }),
            );
        }
        (
            200,
            json!({
                "ok": true,
                "key_id": key_id,
                "sender_node_id": key.node_id,
                "sender_transport_pubkey_hex": self.pss_transport_pubkey_hex(),
                "sender_identity_pubkey_hex": self.pss_identity_pubkey_hex(),
                "sender_transport_pubkey_sig_hex": self.pss_transport_pubkey_sig_hex(),
                "target_node_id": req.target_node_id,
                "threshold": key.threshold,
                "max_signers": key.max_signers,
                "pss_epoch": epoch,
                "recovery_id": recovery_id,
                "group_pubkey_hex": HEXLOWER.encode(key.group_pubkey()),
                "verifying_share_hex": HEXLOWER.encode(&verifying_share),
                "sealed_partial_b64": BASE64.encode(&sealed_partial),
            }),
        )
    }

    /// Decrypts two end-to-end sealed recovery partials with this node's private
    /// X25519 key, verifies Feldman/Lagrange consistency of `s_new * G` against
    /// both live helpers' verifying shares and `group_pubkey`, enforces existing-key
    /// anti-rollback (`install_epoch > cur_epoch`, matching `group_pubkey` and `node_id`)
    /// plus single-use `(key_id, recovery_id)` replay protection, installs the share
    /// into RAM, and atomically flushes ALL in-flight P-256 state for `key_id`.
    pub fn handle_pss_recover_install(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct SealedPartialItem {
            sender_node_id: u16,
            sender_transport_pubkey_hex: String,
            #[serde(default)]
            sender_transport_pubkey_sig_hex: Option<String>,
            verifying_share_hex: String,
            sealed_partial_b64: String,
        }
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            node_id: u16,
            threshold: u16,
            max_signers: u16,
            pss_epoch: u64,
            recovery_id: String,
            group_pubkey_hex: String,
            partials: Vec<SealedPartialItem>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (
                403,
                json!({ "error": "p256 pss/recover-install requires admin control peer" }),
            );
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid p256 pss/recover-install JSON body" }),
                );
            }
        };
        let key_id = req.key_id.trim();
        if !valid_frost_key_id(key_id) {
            return (400, json!({ "error": "invalid p256 key_id" }));
        }
        let recovery_id = req.recovery_id.trim();
        if recovery_id.is_empty()
            || recovery_id.len() > 128
            || recovery_id.as_bytes().contains(&0)
        {
            return (400, json!({ "error": "invalid recovery_id" }));
        }
        if req.partials.len() != 2 {
            return (
                400,
                json!({ "error": "p256 pss/recover-install requires exactly 2 sealed partials" }),
            );
        }
        if req.node_id == 0
            || req.node_id > req.max_signers
            || req.partials[0].sender_node_id == req.partials[1].sender_node_id
            || req.partials[0].sender_node_id == 0
            || req.partials[0].sender_node_id > req.max_signers
            || req.partials[1].sender_node_id == 0
            || req.partials[1].sender_node_id > req.max_signers
            || req.partials[0].sender_node_id == req.node_id
            || req.partials[1].sender_node_id == req.node_id
        {
            return (
                400,
                json!({ "error": "invalid or duplicate sender_node_id in pss/recover-install" }),
            );
        }
        let pk_vec = match HEXLOWER_PERMISSIVE.decode(req.group_pubkey_hex.trim().as_bytes()) {
            Ok(v) if v.len() == 65 => v,
            _ => return (400, json!({ "error": "group_pubkey_hex must be 65 bytes" })),
        };
        let mut pk_arr = [0u8; 65];
        pk_arr.copy_from_slice(&pk_vec);
        let install_epoch = req.pss_epoch.max(1);

        // Pre-flight check existing key & replay invariants before crypto work.
        {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            let epochs = self.key_epochs.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = keys.get(key_id) {
                let cur_epoch = epochs.get(key_id).copied().unwrap_or(1);
                if install_epoch <= cur_epoch {
                    return (
                        409,
                        json!({
                            "error": "pss recovery install_epoch must strictly exceed existing key epoch",
                            "current_epoch": cur_epoch,
                        }),
                    );
                }
                if pk_arr != *existing.group_pubkey() {
                    return (
                        409,
                        json!({ "error": "pss recovery group_pubkey mismatch with existing key" }),
                    );
                }
                if req.node_id != existing.node_id
                    || req.threshold != existing.threshold
                    || req.max_signers != existing.max_signers
                {
                    return (
                        409,
                        json!({ "error": "pss recovery node_id/threshold/max_signers mismatch with existing key" }),
                    );
                }
            } else if let Some(&prev_epoch) = epochs.get(key_id)
                && install_epoch < prev_epoch
            {
                return (
                    409,
                    json!({
                        "error": "pss recovery install_epoch cannot roll back below previously seen epoch",
                        "previous_epoch": prev_epoch,
                    }),
                );
            }
        }
        if self
            .consumed_recovery_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(key_id, recovery_id)
        {
            return (
                409,
                json!({ "error": "recovery_id already consumed for this key_id" }),
            );
        }

        let mut opened_partials: Vec<(u16, Zeroizing<[u8; 32]>, [u8; 65])> = Vec::with_capacity(2);
        for item in &req.partials {
            if let Err(e) = self.verify_peer_pss_transport_sig(
                item.sender_node_id,
                &item.sender_transport_pubkey_hex,
                item.sender_transport_pubkey_sig_hex.as_deref(),
            ) {
                return (403, json!({ "error": e }));
            }
            let sender_pk = match decode_hex_32(&item.sender_transport_pubkey_hex) {
                Ok(pk) => pk,
                Err(e) => return (400, json!({ "error": e })),
            };
            let sealed_raw = match decode_b64_bounded(&item.sealed_partial_b64, PSS_SEALED_SCALAR_LEN + 8) {
                Ok(v) if v.len() == PSS_SEALED_SCALAR_LEN => v,
                _ => return (400, json!({ "error": "invalid sealed_partial_b64 length" })),
            };
            let partial = match pss_open_scalar_with_session(
                &self.pss_transport_kp,
                &sender_pk,
                "p256_pss_recover",
                key_id,
                install_epoch,
                item.sender_node_id,
                req.node_id,
                recovery_id,
                &sealed_raw,
            ) {
                Ok(p) => p,
                Err(_) => {
                    return (
                        400,
                        json!({ "error": "failed to decrypt sealed PSS recovery partial" }),
                    );
                }
            };
            let vs_vec = match HEXLOWER_PERMISSIVE.decode(item.verifying_share_hex.trim().as_bytes()) {
                Ok(v) if v.len() == 65 => v,
                _ => return (400, json!({ "error": "verifying_share_hex must be 65 bytes" })),
            };
            let mut vs_arr = [0u8; 65];
            vs_arr.copy_from_slice(&vs_vec);
            opened_partials.push((item.sender_node_id, partial, vs_arr));
        }

        let recovered = match p256_pss_combine_recovery_partials(
            req.node_id,
            req.threshold,
            req.max_signers,
            &pk_arr,
            &opened_partials[0].1,
            &opened_partials[1].1,
        ) {
            Ok(s) => s,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        if let Err(e) = p256_pss_verify_recovered_share(
            &recovered,
            opened_partials[0].0,
            &opened_partials[0].2,
            opened_partials[1].0,
            &opened_partials[1].2,
        ) {
            return (400, json!({ "error": e.to_string() }));
        }

        // Re-check all anti-rollback & single-use invariants atomically under write locks.
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let mut epochs = self.key_epochs.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = keys.get(key_id) {
            let cur_epoch = epochs.get(key_id).copied().unwrap_or(1);
            if install_epoch <= cur_epoch {
                return (
                    409,
                    json!({
                        "error": "pss recovery install_epoch must strictly exceed existing key epoch",
                        "current_epoch": cur_epoch,
                    }),
                );
            }
            if pk_arr != *existing.group_pubkey() {
                return (
                    409,
                    json!({ "error": "pss recovery group_pubkey mismatch with existing key" }),
                );
            }
            if req.node_id != existing.node_id
                || req.threshold != existing.threshold
                || req.max_signers != existing.max_signers
            {
                return (
                    409,
                    json!({ "error": "pss recovery node_id/threshold/max_signers mismatch with existing key" }),
                );
            }
        } else {
            if let Some(&prev_epoch) = epochs.get(key_id)
                && install_epoch < prev_epoch
            {
                return (
                    409,
                    json!({
                        "error": "pss recovery install_epoch cannot roll back below previously seen epoch",
                        "previous_epoch": prev_epoch,
                    }),
                );
            }
            if keys.len() >= MAX_P256_KEYS {
                return (400, json!({ "error": "maximum P-256 key slots reached" }));
            }
        }
        if !self
            .consumed_recovery_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_consume(key_id, recovery_id)
        {
            return (
                409,
                json!({ "error": "recovery_id already consumed for this key_id" }),
            );
        }
        keys.insert(key_id.to_string(), Arc::new(recovered));
        epochs.insert(key_id.to_string(), install_epoch);
        drop(epochs);
        drop(keys);

        // Atomically flush ALL in-flight P-256 signing & presignature state for this key_id.
        self.flush_in_flight_for_key(key_id);
        (
            200,
            json!({
                "ok": true,
                "key_id": key_id,
                "node_id": req.node_id,
                "pss_epoch": install_epoch,
                "recovery_id": recovery_id,
                "group_pubkey_hex": HEXLOWER.encode(&pk_arr),
            }),
        )
    }

    fn validate_signing_preimage(
        &self,
        key_id: &str,
        message: &[u8],
        purpose: Option<&str>,
        effective_pubkey: &[u8; 65],
        peer_is_control: bool,
    ) -> Result<(), (u16, String)> {
        match purpose.map(str::trim).filter(|s| !s.is_empty()) {
            Some("dnssec") => {
                if !peer_is_control {
                    return Err((
                        403,
                        "p256 dnssec signing requires admin control peer".to_string(),
                    ));
                }
                if !key_id.starts_with("dnssec_") {
                    return Err((
                        403,
                        "p256 dnssec signing requires a dedicated dnssec_* key_id".to_string(),
                    ));
                }
                // RFC 4034 / RFC 6605 DNSSEC RRSIG canonical preimage begins with the
                // 18-byte fixed RRSIG RDATA prefix:
                // type_covered(2) | algorithm(1)==13 | labels(1) | orig_ttl(4) |
                // sig_exp(4) | sig_inc(4) | key_tag(2) | signer_name(>=1) | canonical RRset(>=10).
                if message.len() < 30 || message[2] != 13 {
                    return Err((
                        400,
                        "p256 dnssec signing policy requires valid RFC 4034 algorithm-13 RRSIG preimage".to_string(),
                    ));
                }
                Ok(())
            }
            Some("acme_jws") => {
                if !peer_is_control {
                    return Err((
                        403,
                        "p256 acme_jws signing requires admin control peer".to_string(),
                    ));
                }
                if !key_id.starts_with("acme_") {
                    return Err((
                        403,
                        "p256 acme_jws signing requires a dedicated acme_* key_id".to_string(),
                    ));
                }
                let allowed_tls_spkis: Vec<Vec<u8>> = {
                    let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
                    keys.iter()
                        .filter(|(k, _)| is_tls_p256_key_id(k))
                        .map(|(_, share)| build_p256_spki_der(share.group_pubkey()))
                        .collect()
                };
                let extra_allowed_spki_hashes = parse_acme_allowed_tls_spkis_env();
                validate_acme_jws_preimage(
                    message,
                    &allowed_tls_spkis,
                    &extra_allowed_spki_hashes,
                )
            }
            Some("tls13_cert_verify") => {
                if !is_tls_p256_key_id(key_id) {
                    return Err((
                        403,
                        "p256 tls13_cert_verify signing requires a dedicated tls_* or edge_tls_p256 key_id"
                            .to_string(),
                    ));
                }
                validate_p256_preimage(message, Some("tls13_cert_verify"), effective_pubkey, peer_is_control)
            }
            Some("csr") => {
                if !is_tls_p256_key_id(key_id) {
                    return Err((
                        403,
                        "p256 csr signing requires a dedicated tls_* or edge_tls_p256 key_id"
                            .to_string(),
                    ));
                }
                validate_p256_preimage(message, Some("csr"), effective_pubkey, peer_is_control)
            }
            None => {
                if !is_tls_p256_key_id(key_id) {
                    return Err((
                        400,
                        "explicit purpose is required for non-TLS p256 keys".to_string(),
                    ));
                }
                validate_p256_preimage(message, Some("tls13_cert_verify"), effective_pubkey, peer_is_control)
            }
            Some(_) => Err((400, "unsupported p256 signing purpose".to_string())),
        }
    }
}

fn parse_acme_allowed_tls_spkis_env() -> BTreeSet<[u8; 32]> {
    let mut set = BTreeSet::new();
    let Ok(raw) = std::env::var("MONARCH_P256_ACME_ALLOWED_TLS_SPKIS") else {
        return set;
    };
    for tok in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let trimmed = tok.trim();
        if trimmed.len() == 64
            && let Ok(bytes) = HEXLOWER_PERMISSIVE.decode(trimmed.as_bytes())
            && bytes.len() == 32
        {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            set.insert(arr);
        }
    }
    set
}

/// Strict JSON value AST rejecting duplicate OR case-colliding object keys
/// at every nesting level (defeats Go `encoding/json` case-folding differentials).
enum StrictJsonValue {
    Null,
    Bool,
    Number,
    String(String),
    Array,
    Object(BTreeMap<String, StrictJsonValue>),
}

impl StrictJsonValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, StrictJsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("valid JSON value with unique case-insensitive object keys")
            }

            fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Bool)
            }

            fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Number)
            }

            fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Number)
            }

            fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Number)
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::String(v.to_string()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::String(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<StrictJsonValue>()?.is_some() {}
                Ok(StrictJsonValue::Array)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen_lower = BTreeSet::new();
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, StrictJsonValue>()? {
                    let lower = k.to_ascii_lowercase();
                    if !seen_lower.insert(lower) {
                        return Err(de::Error::custom(
                            "duplicate or case-colliding JSON object key",
                        ));
                    }
                    out.insert(k, v);
                }
                Ok(StrictJsonValue::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

fn percent_decode_strict_ascii(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn is_blocked_acme_keychange_url(url: &str) -> bool {
    let raw_lower = url.to_ascii_lowercase();
    if raw_lower.contains("key-change")
        || raw_lower.contains("keychange")
        || raw_lower.contains("key_change")
    {
        return true;
    }
    let Some(decoded) = percent_decode_strict_ascii(url) else {
        // Malformed percent-encoding in ACME URL fails closed.
        return true;
    };
    let dec_lower = decoded.to_ascii_lowercase();
    dec_lower.contains("key-change")
        || dec_lower.contains("keychange")
        || dec_lower.contains("key_change")
}

/// Validates an RFC 8555 ACME JWS signing input (`<b64url_protected>.<b64url_payload>`):
/// - Protected header must be a strict JSON object with no duplicate or case-colliding keys,
///   exact-case allowlisted RFC 8555 header keys (`alg`, `nonce`, `url`, `jwk`, `kid`),
///   `"alg": "ES256"`, and an `"https://"` `"url"` that does not target RFC 8555 `keyChange`.
/// - Non-empty payload must be a strict JSON object with no duplicate or case-colliding keys,
///   only exact-case allowlisted RFC 8555 payload keys (explicitly blocking `"CSR"`/`"Csr"`,
///   `"oldKey"`, `"account"`, nested JWS keys `"protected"`/`"payload"`/`"signature"`).
/// - When `"csr"` is present (checked case-insensitively as defense-in-depth), validates that
///   the embedded PKCS#10 CSR has valid DER structure and fails closed unless `allowed_tls_spkis`
///   or `extra_allowed_spki_hashes` contains the CSR's exact SubjectPublicKeyInfo.
fn validate_acme_jws_preimage(
    message: &[u8],
    allowed_tls_spkis: &[Vec<u8>],
    extra_allowed_spki_hashes: &BTreeSet<[u8; 32]>,
) -> Result<(), (u16, String)> {
    const ALLOWED_PROTECTED_KEYS: &[&str] = &["alg", "nonce", "url", "jwk", "kid"];
    const ALLOWED_PAYLOAD_KEYS: &[&str] = &[
        "identifiers",
        "notBefore",
        "notAfter",
        "csr",
        "termsOfServiceAgreed",
        "contact",
        "status",
        "onlyReturnExisting",
        "certificate",
        "reason",
    ];
    const BLOCKED_KEYCHANGE_OR_JWS_KEYS: &[&str] = &[
        "oldkey",
        "account",
        "protected",
        "payload",
        "signature",
        "signatures",
        "header",
        "externalaccountbinding",
    ];

    let text = std::str::from_utf8(message)
        .map_err(|_| (400, "acme_jws preimage must be UTF-8".to_string()))?;
    let Some((prot_b64, payload_b64)) = text.split_once('.') else {
        return Err((400, "acme_jws preimage must be <protected>.<payload>".to_string()));
    };
    if payload_b64.contains('.') || prot_b64.is_empty() {
        return Err((400, "malformed acme_jws signing input".to_string()));
    }
    let prot_bytes = BASE64URL_NOPAD
        .decode(prot_b64.as_bytes())
        .map_err(|_| (400, "invalid base64url in acme_jws protected header".to_string()))?;
    let prot_val: StrictJsonValue = serde_json::from_slice(&prot_bytes).map_err(|_| {
        (
            400,
            "invalid JSON or duplicate/case-colliding keys in acme_jws protected header"
                .to_string(),
        )
    })?;
    let Some(prot_obj) = prot_val.as_object() else {
        return Err((
            400,
            "acme_jws protected header must be a JSON object".to_string(),
        ));
    };
    for key in prot_obj.keys() {
        if !ALLOWED_PROTECTED_KEYS.contains(&key.as_str()) {
            return Err((
                403,
                format!("disallowed key in acme_jws protected header: {key}"),
            ));
        }
    }
    if prot_obj.contains_key("jwk") && prot_obj.contains_key("kid") {
        return Err((
            400,
            "acme_jws protected header must not contain both jwk and kid".to_string(),
        ));
    }
    if prot_obj.get("alg").and_then(StrictJsonValue::as_str) != Some("ES256") {
        return Err((400, "acme_jws protected header must specify alg=ES256".to_string()));
    }
    let url = prot_obj
        .get("url")
        .and_then(StrictJsonValue::as_str)
        .unwrap_or("");
    if !url.starts_with("https://")
        || url.len() <= "https://".len()
        || url.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'#')
    {
        return Err((400, "acme_jws protected header must contain an https:// url".to_string()));
    }
    if is_blocked_acme_keychange_url(url) {
        return Err((
            403,
            "acme_jws policy blocks RFC 8555 keyChange requests".to_string(),
        ));
    }

    if !payload_b64.is_empty() {
        let payload_bytes = BASE64URL_NOPAD
            .decode(payload_b64.as_bytes())
            .map_err(|_| (400, "invalid base64url in acme_jws payload".to_string()))?;
        let payload_val: StrictJsonValue = serde_json::from_slice(&payload_bytes).map_err(|_| {
            (
                400,
                "invalid JSON or duplicate/case-colliding keys in acme_jws payload".to_string(),
            )
        })?;
        let Some(payload_obj) = payload_val.as_object() else {
            return Err((400, "acme_jws payload must be a JSON object".to_string()));
        };
        for key in payload_obj.keys() {
            let lower = key.to_ascii_lowercase();
            if BLOCKED_KEYCHANGE_OR_JWS_KEYS.contains(&lower.as_str()) {
                return Err((
                    403,
                    format!("acme_jws policy blocks keyChange/nested JWS payload key: {key}"),
                ));
            }
            if !ALLOWED_PAYLOAD_KEYS.contains(&key.as_str()) {
                return Err((
                    403,
                    format!("disallowed key in acme_jws payload: {key}"),
                ));
            }
        }
        // Defense-in-depth case-insensitive lookup of `csr` (in addition to strict allowlist).
        if let Some((csr_key, csr_val)) = payload_obj
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("csr"))
        {
            if csr_key != "csr" {
                return Err((
                    403,
                    "acme_jws payload must use exact lowercase key 'csr'".to_string(),
                ));
            }
            let Some(csr_b64) = csr_val.as_str() else {
                return Err((
                    400,
                    "acme_jws payload 'csr' field must be a base64url string".to_string(),
                ));
            };
            let csr_der = BASE64URL_NOPAD
                .decode(csr_b64.as_bytes())
                .map_err(|_| (400, "invalid base64url csr in acme_jws finalize payload".to_string()))?;
            let csr_spki = extract_spki_from_pkcs10_csr(&csr_der).ok_or_else(|| {
                (400, "malformed PKCS#10 CSR in acme_jws finalize payload".to_string())
            })?;
            let csr_spki_sha256: [u8; 32] = Sha256::digest(csr_spki).into();
            let allowed_by_loaded = allowed_tls_spkis.iter().any(|s| s == csr_spki);
            let allowed_by_pin = extra_allowed_spki_hashes.contains(&csr_spki_sha256);
            // Fail closed whenever neither a loaded Monarch threshold TLS key nor a pinned
            // SHA-256 SPKI hash in MONARCH_P256_ACME_ALLOWED_TLS_SPKIS authorizes the CSR.
            if !allowed_by_loaded && !allowed_by_pin {
                return Err((
                    403,
                    "acme_jws finalize CSR SPKI is not authorized by Monarch threshold TLS keys"
                        .to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn extract_spki_from_pkcs10_csr(csr_der: &[u8]) -> Option<&[u8]> {
    let (outer_tag, _, outer_body, outer_rest) = parse_der_tlv(csr_der)?;
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return None;
    }
    let (cri_tag, _, cri_body, _) = parse_der_tlv(outer_body)?;
    if cri_tag != 0x30 {
        return None;
    }
    let (ver_tag, _, ver_val, rest) = parse_der_tlv(cri_body)?;
    if ver_tag != 0x02 || ver_val != [0x00] {
        return None;
    }
    let (subj_tag, _, _, rest) = parse_der_tlv(rest)?;
    if subj_tag != 0x30 {
        return None;
    }
    let (spki_tag, spki_full, _, _) = parse_der_tlv(rest)?;
    if spki_tag != 0x30 {
        return None;
    }
    Some(spki_full)
}

struct ParsedTweakSpec {
    scalar: P256Scalar,
}

fn parse_optional_tweak_spec(
    tweak_domain: Option<&str>,
    tweak_epoch: Option<u64>,
) -> Result<Option<ParsedTweakSpec>, (u16, String)> {
    match (tweak_domain, tweak_epoch) {
        (None, None) => Ok(None),
        (Some(raw_domain), Some(epoch)) => {
            let domain = normalize_and_validate_tweak_domain(raw_domain).map_err(|_| {
                (
                    400,
                    "invalid tweak_domain (must be a valid RFC 1123 DNS hostname)".to_string(),
                )
            })?;
            let scalar = derive_customer_tls_tweak(&domain, epoch);
            Ok(Some(ParsedTweakSpec { scalar }))
        }
        _ => Err((
            400,
            "tweak_domain and tweak_epoch must both be provided or both omitted".to_string(),
        )),
    }
}

pub fn p256_r1_context_digest_hex(key_id: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(key_id.as_bytes()))
}

pub fn p256_r2_context_digest_hex(key_id: &str, peer_r_point: &[u8; 65], message: &[u8]) -> String {
    p256_r2_context_digest_hex_with_tweak(key_id, peer_r_point, message, None)
}

pub fn p256_r2_context_digest_hex_with_tweak(
    key_id: &str,
    peer_r_point: &[u8; 65],
    message: &[u8],
    tweak: Option<(&str, u64)>,
) -> String {
    let mut h = Sha256::new();
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(peer_r_point);
    h.update(b"\0");
    h.update(message);
    if let Some((norm_domain, epoch)) = tweak {
        h.update(b"\0tweak\0");
        h.update(norm_domain.as_bytes());
        h.update(b"\0");
        h.update(epoch.to_be_bytes());
    }
    HEXLOWER.encode(&h.finalize())
}

pub fn p256_r3_context_digest_hex(key_id: &str, session_id: &[u8; 16], message: &[u8]) -> String {
    p256_r3_context_digest_hex_with_tweak(key_id, session_id, message, None)
}

pub fn p256_r3_context_digest_hex_with_tweak(
    key_id: &str,
    session_id: &[u8; 16],
    message: &[u8],
    tweak: Option<(&str, u64)>,
) -> String {
    let mut h = Sha256::new();
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(session_id);
    h.update(b"\0");
    h.update(message);
    if let Some((norm_domain, epoch)) = tweak {
        h.update(b"\0tweak\0");
        h.update(norm_domain.as_bytes());
        h.update(b"\0");
        h.update(epoch.to_be_bytes());
    }
    HEXLOWER.encode(&h.finalize())
}

pub fn p256_session_context_digest_hex(session_id: &[u8; 16], payload: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(session_id);
    h.update(b"\0");
    h.update(payload);
    HEXLOWER.encode(&h.finalize())
}

fn normalize_requester_node_id(requester_node_id: Option<&str>) -> Option<String> {
    requester_node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Parses a single canonical ASN.1 DER TLV element.
/// Returns `(tag, full_tlv_bytes, value_bytes, remaining_bytes)`.
#[allow(clippy::type_complexity)]
fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    if (tag & 0x1F) == 0x1F {
        return None;
    }
    let len_byte = input[1];
    let (header_len, value_len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else if len_byte == 0x80 {
        return None;
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        if input[2] == 0x00 {
            return None;
        }
        let mut len: usize = 0;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return None;
        }
        (2 + num_octets, len)
    };
    let end = header_len.checked_add(value_len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[..end], &input[header_len..end], &input[end..]))
}

/// Validates that `message` is either an RFC 8446 TLS 1.3 server
/// `CertificateVerify` preimage OR (ONLY for admin control peers when
/// `purpose == Some("csr")`) a strict ASN.1 DER `CertificationRequestInfo`:
/// `SEQUENCE { version INTEGER(0), subject Name, subjectPKInfo SubjectPublicKeyInfo, attributes [0] }`
/// whose 3rd element (`subjectPKInfo`) equals this key's exact P-256 SPKI verbatim.
fn validate_p256_preimage(
    message: &[u8],
    purpose: Option<&str>,
    group_pubkey: &[u8; 65],
    peer_is_control: bool,
) -> Result<(), (u16, String)> {
    match purpose.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("tls13_cert_verify") => {
            if is_valid_tls13_server_cert_verify_preimage(message) {
                Ok(())
            } else {
                Err((
                    400,
                    "p256 signing policy requires valid RFC 8446 server CertificateVerify preimage"
                        .to_string(),
                ))
            }
        }
        Some("csr") => {
            if !peer_is_control {
                return Err((
                    403,
                    "p256 CSR signing requires admin control peer".to_string(),
                ));
            }
            let expected_spki = build_p256_spki_der(group_pubkey);
            // Minimal valid DER CertificationRequestInfo overhead:
            // 2B outer SEQUENCE + 3B version + 2B empty subject + 2B empty attributes = 9B.
            if message.len() < expected_spki.len() + 9 || message.len() > 4096 {
                return Err((
                    400,
                    "p256 CSR signing policy requires DER CertificationRequestInfo matching this key's SPKI".to_string(),
                ));
            }
            let Some((outer_tag, _, body, outer_rest)) = parse_der_tlv(message) else {
                return Err((400, "malformed DER SEQUENCE in CSR preimage".to_string()));
            };
            if outer_tag != 0x30 || !outer_rest.is_empty() {
                return Err((400, "malformed DER SEQUENCE in CSR preimage".to_string()));
            }
            let Some((ver_tag, _, ver_val, rest)) = parse_der_tlv(body) else {
                return Err((
                    400,
                    "p256 CSR signing policy requires DER CertificationRequestInfo matching this key's SPKI".to_string(),
                ));
            };
            if ver_tag != 0x02 || ver_val != [0x00] {
                return Err((
                    400,
                    "p256 CSR signing policy requires CertificationRequestInfo version 0"
                        .to_string(),
                ));
            }
            let Some((subj_tag, _, _, rest)) = parse_der_tlv(rest) else {
                return Err((
                    400,
                    "p256 CSR signing policy requires valid subject Name in CertificationRequestInfo".to_string(),
                ));
            };
            if subj_tag != 0x30 {
                return Err((
                    400,
                    "p256 CSR signing policy requires valid subject Name in CertificationRequestInfo".to_string(),
                ));
            }
            let Some((spki_tag, spki_full, _, rest)) = parse_der_tlv(rest) else {
                return Err((
                    400,
                    "p256 CSR signing policy requires DER CertificationRequestInfo matching this key's SPKI".to_string(),
                ));
            };
            if spki_tag != 0x30 || spki_full != expected_spki.as_slice() {
                return Err((
                    400,
                    "p256 CSR signing policy requires element #3 subjectPKInfo to match this key's SPKI verbatim".to_string(),
                ));
            }
            let Some((attr_tag, _, _, tail)) = parse_der_tlv(rest) else {
                return Err((
                    400,
                    "p256 CSR signing policy requires attributes [0] in CertificationRequestInfo"
                        .to_string(),
                ));
            };
            if attr_tag != 0xA0 || !tail.is_empty() {
                return Err((
                    400,
                    "p256 CSR signing policy requires exact CertificationRequestInfo structure"
                        .to_string(),
                ));
            }
            Ok(())
        }
        Some(_) => Err((400, "unsupported p256 signing purpose".to_string())),
    }
}

fn decode_hex_16(raw: &str) -> Result<[u8; 16], String> {
    let v = HEXLOWER_PERMISSIVE
        .decode(raw.trim().as_bytes())
        .map_err(|_| "invalid hex session_id".to_string())?;
    v.try_into()
        .map_err(|_| "session_id must be 16 bytes (32 hex chars)".to_string())
}

fn decode_hex_32(raw: &str) -> Result<[u8; 32], String> {
    let v = HEXLOWER_PERMISSIVE
        .decode(raw.trim().as_bytes())
        .map_err(|_| "invalid 32-byte hex field".to_string())?;
    v.try_into()
        .map_err(|_| "expected 32-byte hex field (64 hex chars)".to_string())
}

fn decode_b64_fixed<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let v = BASE64
        .decode(raw.trim().as_bytes())
        .map_err(|_| "invalid base64 field".to_string())?;
    v.try_into()
        .map_err(|_| format!("expected {N} decoded bytes"))
}

fn decode_b64_bounded(raw: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    if raw.len() > (max_bytes * 4 / 3) + 16 {
        return Err("base64 field exceeds limit".to_string());
    }
    let v = BASE64
        .decode(raw.trim().as_bytes())
        .map_err(|_| "invalid base64 field".to_string())?;
    if v.len() > max_bytes {
        return Err("decoded field exceeds limit".to_string());
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::{
        build_tls13_server_cert_verify_preimage, finalize_p256_threshold_signature,
    };

    #[test]
    fn monarch_2of3_p256_http_state_machine_signs_tls13_and_rejects_arbitrary_messages() {
        let ceremony = generate_p256_ceremony("tls_p256", 2, 3).unwrap();
        let group_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(ceremony.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();

        let nodes: Vec<MonarchP256State> = (0..3).map(|_| MonarchP256State::default()).collect();
        for (idx, (_, tok)) in ceremony.node_tokens.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({"token": tok.as_str()})).unwrap();
            let (status, _) = nodes[idx].handle_unseal(&mut body, true);
            assert_eq!(status, 200);
        }

        let th: [u8; 32] = Sha256::digest(b"transcript-hash-edge-tls13").into();
        let preimage = build_tls13_server_cert_verify_preimage(&th).unwrap();
        let msg_hash: [u8; 32] = Sha256::digest(&preimage).into();

        // Reject arbitrary non-TLS13 message
        let mut r1_bad = serde_json::to_vec(&json!({"key_id": "tls_p256"})).unwrap();
        let (s, r1_j) = nodes[1].handle_sign_r1(&mut r1_bad, false, None);
        assert_eq!(s, 200);
        let mut r2_bad = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1_j["node_id"],
            "peer_r_point_b64": r1_j["r_point_b64"],
            "base_ot_sender_b64": r1_j["base_ot_sender_b64"],
            "message_b64": BASE64.encode(b"arbitrary-not-tls13"),
        }))
        .unwrap();
        let (s, _) = nodes[0].handle_sign_r2(&mut r2_bad, false, None);
        assert_eq!(s, 400);

        // Non-control caller MUST be rejected when requesting CSR signing
        let mut r2_csr = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1_j["node_id"],
            "peer_r_point_b64": r1_j["r_point_b64"],
            "base_ot_sender_b64": r1_j["base_ot_sender_b64"],
            "message_b64": BASE64.encode(&preimage),
            "purpose": "csr",
        }))
        .unwrap();
        let (s, _) = nodes[0].handle_sign_r2(&mut r2_csr, false, None);
        assert_eq!(s, 403);

        // Succeed across every 2-of-3 quorum pair: (0,1), (0,2), (1,2)
        for &(a, b) in &[(0usize, 1usize), (0, 2), (1, 2)] {
            let mut b1 = serde_json::to_vec(&json!({"key_id": "tls_p256"})).unwrap();
            let (s, r1) = nodes[b].handle_sign_r1(&mut b1, false, None);
            assert_eq!(s, 200);

            let mut b2 = serde_json::to_vec(&json!({
                "key_id": "tls_p256",
                "peer_node_id": r1["node_id"],
                "peer_r_point_b64": r1["r_point_b64"],
                "base_ot_sender_b64": r1["base_ot_sender_b64"],
                "message_b64": BASE64.encode(&preimage),
                "purpose": "tls13_cert_verify",
            }))
            .unwrap();
            let (s, r2) = nodes[a].handle_sign_r2(&mut b2, false, None);
            assert_eq!(s, 200);

            let mut b3 = serde_json::to_vec(&json!({
                "session_id": r1["session_id"],
                "key_id": "tls_p256",
                "peer_node_id": r2["node_id"],
                "peer_r_point_b64": r2["r_point_b64"],
                "base_ot_reply_b64": r2["base_ot_reply_b64"],
                "message_b64": BASE64.encode(&preimage),
                "purpose": "tls13_cert_verify",
            }))
            .unwrap();
            let (s, r3) = nodes[b].handle_sign_r3(&mut b3, false, None);
            assert_eq!(s, 200);

            let mut b4 = serde_json::to_vec(&json!({
                "session_id": r2["session_id"],
                "iknp_matrix_b64": r3["iknp_matrix_b64"],
            }))
            .unwrap();
            let (s, r4) = nodes[a].handle_sign_r4(&mut b4, false, None);
            assert_eq!(s, 200);

            let mut b5 = serde_json::to_vec(&json!({
                "session_id": r3["session_id"],
                "dkls_proof_b64": r4["dkls_proof_b64"],
            }))
            .unwrap();
            let (s, r5) = nodes[b].handle_sign_r5(&mut b5, false, None);
            assert_eq!(s, 200);

            assert_eq!(r4["r_hex"], r5["r_hex"]);
            let r_be: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(r4["r_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            let s1_be: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(r4["s_share_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            let s2_be: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(r5["s_share_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            let s1 = P256Scalar::from_be_bytes_mod_n(&s1_be);
            let s2 = P256Scalar::from_be_bytes_mod_n(&s2_be);
            let der_sig =
                finalize_p256_threshold_signature(&group_pk, &msg_hash, &r_be, s1, s2).unwrap();
            assert_eq!(der_sig[0], 0x30);
        }
    }

    #[test]
    fn presign_2of3_offline_then_online_1rtt_and_single_use_burn() {
        let ceremony = generate_p256_ceremony("tls_p256_presig", 2, 3).unwrap();
        let group_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(ceremony.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let n1 = MonarchP256State::default();
        let n2 = MonarchP256State::default();
        n1.unseal_token(&ceremony.node_tokens[0].1).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1).unwrap();

        // Offline phase: r1 -> presign/r2 -> presign/r3 -> presign/r4 -> presign/r5 (NO message!)
        let mut b1 = serde_json::to_vec(&json!({ "key_id": "tls_p256_presig" })).unwrap();
        let (s1, r1) = n2.handle_sign_r1(&mut b1, true, None);
        assert_eq!(s1, 200);
        let mut b2 = serde_json::to_vec(&json!({
            "key_id": "tls_p256_presig",
            "peer_node_id": r1["node_id"],
            "peer_r_point_b64": r1["r_point_b64"],
            "base_ot_sender_b64": r1["base_ot_sender_b64"],
        }))
        .unwrap();
        let (s2, r2) = n1.handle_presign_r2(&mut b2, true, None);
        assert_eq!(s2, 200);
        let mut b3 = serde_json::to_vec(&json!({
            "session_id": r1["session_id"],
            "key_id": "tls_p256_presig",
            "peer_node_id": r2["node_id"],
            "peer_r_point_b64": r2["r_point_b64"],
            "base_ot_reply_b64": r2["base_ot_reply_b64"],
        }))
        .unwrap();
        let (s3, r3) = n2.handle_presign_r3(&mut b3, true, None);
        assert_eq!(s3, 200);
        let mut b4 = serde_json::to_vec(&json!({
            "session_id": r2["session_id"],
            "iknp_matrix_b64": r3["iknp_matrix_b64"],
        }))
        .unwrap();
        let (s4, r4) = n1.handle_presign_r4(&mut b4, true, None);
        assert_eq!(s4, 200);
        let mut b5 = serde_json::to_vec(&json!({
            "session_id": r3["session_id"],
            "dkls_proof_b64": r4["dkls_proof_b64"],
        }))
        .unwrap();
        let (s5, r5) = n2.handle_presign_r5(&mut b5, true, None);
        assert_eq!(s5, 200);
        assert_eq!(r4["r_hex"], r5["r_hex"]);

        // Online 1-RTT signing with RFC 8446 TLS 1.3 CertificateVerify preimage
        let mut msg = vec![0x20u8; 64];
        msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        msg.extend_from_slice(&[0x5au8; 32]);
        let msg_hash: [u8; 32] = Sha256::digest(&msg).into();

        let mut sa_body = serde_json::to_vec(&json!({
            "presig_id": r4["presig_id"],
            "key_id": "tls_p256_presig",
            "message_b64": BASE64.encode(&msg),
            "purpose": "tls13_cert_verify",
        }))
        .unwrap();
        let (ssa, rsa) = n1.handle_presign_sign(&mut sa_body, true, None);
        assert_eq!(ssa, 200);

        let mut sb_body = serde_json::to_vec(&json!({
            "presig_id": r5["presig_id"],
            "key_id": "tls_p256_presig",
            "message_b64": BASE64.encode(&msg),
            "purpose": "tls13_cert_verify",
        }))
        .unwrap();
        let (ssb, rsb) = n2.handle_presign_sign(&mut sb_body, true, None);
        assert_eq!(ssb, 200);

        let r_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(r4["r_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let s1_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(rsa["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let s2_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(rsb["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let der = finalize_p256_threshold_signature(
            &group_pk,
            &msg_hash,
            &r_be,
            P256Scalar::from_be_bytes_mod_n(&s1_be),
            P256Scalar::from_be_bytes_mod_n(&s2_be),
        )
        .unwrap();
        assert_eq!(der[0], 0x30);

        // Replay of the same presig_id MUST fail (single-use atomic burn!)
        let mut replay = serde_json::to_vec(&json!({
            "presig_id": r4["presig_id"],
            "key_id": "tls_p256_presig",
            "message_b64": BASE64.encode(&msg),
            "purpose": "tls13_cert_verify",
        }))
        .unwrap();
        let (s_rep, _) = n1.handle_presign_sign(&mut replay, true, None);
        assert_eq!(s_rep, 400);
    }

    #[test]
    fn p256_csr_preimage_uses_strict_der_parsing_and_rejects_smuggled_spki() {
        let ceremony = generate_p256_ceremony("tls_p256", 2, 3).unwrap();
        let group_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(ceremony.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let other = generate_p256_ceremony("tls_other", 2, 3).unwrap();
        let other_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(other.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();

        let expected_spki = build_p256_spki_der(&group_pk);
        let attacker_spki = build_p256_spki_der(&other_pk);

        let der_wrap = |tag: u8, body: &[u8]| -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else if body.len() <= 0xFF {
                out.push(0x81);
                out.push(body.len() as u8);
            } else {
                out.push(0x82);
                out.push((body.len() >> 8) as u8);
                out.push((body.len() & 0xFF) as u8);
            }
            out.extend_from_slice(body);
            out
        };

        let ver = vec![0x02, 0x01, 0x00];
        let empty_subject = vec![0x30, 0x00];
        let empty_attrs = vec![0xA0, 0x00];

        let valid_cri = der_wrap(
            0x30,
            &[
                ver.clone(),
                empty_subject.clone(),
                expected_spki.clone(),
                empty_attrs.clone(),
            ]
            .concat(),
        );
        assert!(validate_p256_preimage(&valid_cri, Some("csr"), &group_pk, true).is_ok());

        // Smuggling expected_spki in subject Name while placing attacker_spki in element #3 MUST fail.
        let smuggled_subject = der_wrap(0x30, &expected_spki);
        let spoofed_cri = der_wrap(
            0x30,
            &[
                ver.clone(),
                smuggled_subject,
                attacker_spki.clone(),
                empty_attrs.clone(),
            ]
            .concat(),
        );
        assert!(validate_p256_preimage(&spoofed_cri, Some("csr"), &group_pk, true).is_err());

        // Smuggling expected_spki in attributes [0] while placing attacker_spki in element #3 MUST fail.
        let smuggled_attrs = der_wrap(0xA0, &expected_spki);
        let spoofed_attrs_cri = der_wrap(
            0x30,
            &[ver, empty_subject, attacker_spki, smuggled_attrs].concat(),
        );
        assert!(validate_p256_preimage(&spoofed_attrs_cri, Some("csr"), &group_pk, true).is_err());
    }

    #[test]
    fn p256_tweaked_customer_csr_and_presign_tls13() {
        let ceremony = generate_p256_ceremony("tls_p256", 2, 3).unwrap();
        let group_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(ceremony.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();

        let node_a = MonarchP256State::default();
        let node_b = MonarchP256State::default();
        node_a.unseal_token(&ceremony.node_tokens[0].1).unwrap();
        node_b.unseal_token(&ceremony.node_tokens[1].1).unwrap();

        // 1. Tweaked pubkey helper endpoint + invalid domain rejection
        let mut bad_pk_req = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "tweak_domain": "*.shop.example.com",
            "tweak_epoch": 1,
        }))
        .unwrap();
        assert_eq!(node_a.handle_tweaked_pubkey(&mut bad_pk_req).0, 400);

        let mut pk_req = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "tweak_domain": "Shop.Example.COM.",
            "tweak_epoch": 1,
        }))
        .unwrap();
        let (st_pk, pk_json) = node_a.handle_tweaked_pubkey(&mut pk_req);
        assert_eq!(st_pk, 200);
        assert_eq!(pk_json["tweak_domain"], "shop.example.com");
        let shop_tweak = derive_customer_tls_tweak("shop.example.com", 1);
        let shop_pk = tweak_p256_pubkey_uncompressed(&group_pk, &shop_tweak).unwrap();
        assert_eq!(
            pk_json["tweaked_pubkey_hex"].as_str().unwrap(),
            HEXLOWER.encode(&shop_pk)
        );
        let shop_spki = build_p256_spki_der(&shop_pk);
        assert_eq!(
            pk_json["spki_sha256_hex"].as_str().unwrap(),
            HEXLOWER.encode(&Sha256::digest(&shop_spki))
        );

        // 2. Tweaked PKCS#10 CSR signing (purpose = "csr", control peer only)
        let der_wrap = |tag: u8, body: &[u8]| -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else {
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        };
        let shop_cri = der_wrap(
            0x30,
            &[
                vec![0x02, 0x01, 0x00],
                vec![0x30, 0x00],
                shop_spki.clone(),
                vec![0xA0, 0x00],
            ]
            .concat(),
        );

        let mut b1 = serde_json::to_vec(&json!({ "key_id": "tls_p256" })).unwrap();
        let (s1, r1) = node_b.handle_sign_r1(&mut b1, true, None);
        assert_eq!(s1, 200);

        // Untweaked CSR call must reject tweaked SPKI
        let mut bad_untweaked = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1["node_id"],
            "peer_r_point_b64": r1["r_point_b64"],
            "base_ot_sender_b64": r1["base_ot_sender_b64"],
            "message_b64": BASE64.encode(&shop_cri),
            "purpose": "csr",
        }))
        .unwrap();
        assert_eq!(node_a.handle_sign_r2(&mut bad_untweaked, true, None).0, 400);

        // Partial tweak (domain without epoch) must return 400
        let mut partial_tweak = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1["node_id"],
            "peer_r_point_b64": r1["r_point_b64"],
            "base_ot_sender_b64": r1["base_ot_sender_b64"],
            "message_b64": BASE64.encode(&shop_cri),
            "purpose": "csr",
            "tweak_domain": "shop.example.com",
        }))
        .unwrap();
        assert_eq!(node_a.handle_sign_r2(&mut partial_tweak, true, None).0, 400);

        // Valid tweaked CSR signing succeeds across r2 -> r3 -> r4 -> r5
        let mut b2 = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1["node_id"],
            "peer_r_point_b64": r1["r_point_b64"],
            "base_ot_sender_b64": r1["base_ot_sender_b64"],
            "message_b64": BASE64.encode(&shop_cri),
            "purpose": "csr",
            "tweak_domain": "shop.example.com",
            "tweak_epoch": 1,
        }))
        .unwrap();
        let (s2, r2) = node_a.handle_sign_r2(&mut b2, true, None);
        assert_eq!(s2, 200);

        let mut b3 = serde_json::to_vec(&json!({
            "session_id": r1["session_id"],
            "key_id": "tls_p256",
            "peer_node_id": r2["node_id"],
            "peer_r_point_b64": r2["r_point_b64"],
            "base_ot_reply_b64": r2["base_ot_reply_b64"],
            "message_b64": BASE64.encode(&shop_cri),
            "purpose": "csr",
            "tweak_domain": "shop.example.com",
            "tweak_epoch": 1,
        }))
        .unwrap();
        let (s3, r3) = node_b.handle_sign_r3(&mut b3, true, None);
        assert_eq!(s3, 200);

        let mut b4 = serde_json::to_vec(&json!({
            "session_id": r2["session_id"],
            "iknp_matrix_b64": r3["iknp_matrix_b64"],
        }))
        .unwrap();
        let (s4, r4) = node_a.handle_sign_r4(&mut b4, true, None);
        assert_eq!(s4, 200);

        let mut b5 = serde_json::to_vec(&json!({
            "session_id": r3["session_id"],
            "dkls_proof_b64": r4["dkls_proof_b64"],
        }))
        .unwrap();
        let (s5, r5) = node_b.handle_sign_r5(&mut b5, true, None);
        assert_eq!(s5, 200);

        let r_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(r4["r_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let s1_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(r4["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let s2_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(r5["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let cri_hash: [u8; 32] = Sha256::digest(&shop_cri).into();
        let csr_sig = finalize_p256_threshold_signature(
            &shop_pk,
            &cri_hash,
            &r_be,
            P256Scalar::from_be_bytes_mod_n(&s1_be),
            P256Scalar::from_be_bytes_mod_n(&s2_be),
        )
        .unwrap();
        assert_eq!(csr_sig[0], 0x30);
        // Must NOT verify under untweaked group key
        assert!(
            finalize_p256_threshold_signature(
                &group_pk,
                &cri_hash,
                &r_be,
                P256Scalar::from_be_bytes_mod_n(&s1_be),
                P256Scalar::from_be_bytes_mod_n(&s2_be),
            )
            .is_err()
        );

        // 3. Domain-agnostic warm presignature reused for blog.example.org epoch 3 TLS 1.3!
        let mut p1 = serde_json::to_vec(&json!({ "key_id": "tls_p256" })).unwrap();
        let (sp1, pr1) = node_b.handle_sign_r1(&mut p1, true, None);
        assert_eq!(sp1, 200);
        let mut p2 = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": pr1["node_id"],
            "peer_r_point_b64": pr1["r_point_b64"],
            "base_ot_sender_b64": pr1["base_ot_sender_b64"],
        }))
        .unwrap();
        let (sp2, pr2) = node_a.handle_presign_r2(&mut p2, true, None);
        assert_eq!(sp2, 200);
        let mut p3 = serde_json::to_vec(&json!({
            "session_id": pr1["session_id"],
            "key_id": "tls_p256",
            "peer_node_id": pr2["node_id"],
            "peer_r_point_b64": pr2["r_point_b64"],
            "base_ot_reply_b64": pr2["base_ot_reply_b64"],
        }))
        .unwrap();
        let (sp3, pr3) = node_b.handle_presign_r3(&mut p3, true, None);
        assert_eq!(sp3, 200);
        let mut p4 = serde_json::to_vec(&json!({
            "session_id": pr2["session_id"],
            "iknp_matrix_b64": pr3["iknp_matrix_b64"],
        }))
        .unwrap();
        let (sp4, pr4) = node_a.handle_presign_r4(&mut p4, true, None);
        assert_eq!(sp4, 200);
        let mut p5 = serde_json::to_vec(&json!({
            "session_id": pr3["session_id"],
            "dkls_proof_b64": pr4["dkls_proof_b64"],
        }))
        .unwrap();
        let (sp5, pr5) = node_b.handle_presign_r5(&mut p5, true, None);
        assert_eq!(sp5, 200);

        let th: [u8; 32] = Sha256::digest(b"blog-tls13-transcript").into();
        let tls_preimage = build_tls13_server_cert_verify_preimage(&th).unwrap();
        let tls_hash: [u8; 32] = Sha256::digest(&tls_preimage).into();
        let mut psa_body = serde_json::to_vec(&json!({
            "presig_id": pr4["presig_id"],
            "key_id": "tls_p256",
            "message_b64": BASE64.encode(&tls_preimage),
            "purpose": "tls13_cert_verify",
            "tweak_domain": "blog.example.org",
            "tweak_epoch": 3,
        }))
        .unwrap();
        let (ssa, rsa) = node_a.handle_presign_sign(&mut psa_body, true, None);
        assert_eq!(ssa, 200);
        let mut psb_body = serde_json::to_vec(&json!({
            "presig_id": pr5["presig_id"],
            "key_id": "tls_p256",
            "message_b64": BASE64.encode(&tls_preimage),
            "purpose": "tls13_cert_verify",
            "tweak_domain": "blog.example.org",
            "tweak_epoch": 3,
        }))
        .unwrap();
        let (ssb, rsb) = node_b.handle_presign_sign(&mut psb_body, true, None);
        assert_eq!(ssb, 200);

        let blog_tweak = derive_customer_tls_tweak("blog.example.org", 3);
        let blog_pk = tweak_p256_pubkey_uncompressed(&group_pk, &blog_tweak).unwrap();
        let pr_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(pr4["r_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let ps1_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(rsa["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let ps2_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(rsb["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let tls_sig = finalize_p256_threshold_signature(
            &blog_pk,
            &tls_hash,
            &pr_be,
            P256Scalar::from_be_bytes_mod_n(&ps1_be),
            P256Scalar::from_be_bytes_mod_n(&ps2_be),
        )
        .unwrap();
        assert_eq!(tls_sig[0], 0x30);
        assert!(
            finalize_p256_threshold_signature(
                &shop_pk,
                &tls_hash,
                &pr_be,
                P256Scalar::from_be_bytes_mod_n(&ps1_be),
                P256Scalar::from_be_bytes_mod_n(&ps2_be),
            )
            .is_err()
        );
    }

    #[test]
    fn dkls19_rejects_mismatched_message_and_tampered_proof_and_enforces_purpose_and_encrypted_pss() {
        // 1. Cross-key-purpose confusion & fail-closed acme_jws SPKI check (H-9)
        let dnssec = generate_p256_ceremony("dnssec_zsk", 2, 3).unwrap();
        let acme = generate_p256_ceremony("acme_acct", 2, 3).unwrap();
        let tls = generate_p256_ceremony("tls_p256", 2, 3).unwrap();

        let nodes: Vec<MonarchP256State> = (0..3).map(|_| MonarchP256State::default()).collect();
        for (i, node) in nodes.iter().enumerate() {
            node.unseal_token(&dnssec.node_tokens[i].1).unwrap();
            node.unseal_token(&acme.node_tokens[i].1).unwrap();
        }
        let th: [u8; 32] = Sha256::digest(b"cross-purpose-test").into();
        let tls_preimage = build_tls13_server_cert_verify_preimage(&th).unwrap();
        let mut r1_dns = serde_json::to_vec(&json!({"key_id": "dnssec_zsk"})).unwrap();
        let (s, r1j) = nodes[1].handle_sign_r1(&mut r1_dns, false, None);
        assert_eq!(s, 200);

        // Using tls13_cert_verify or omitting purpose on dnssec_* MUST be rejected.
        for purpose_field in [json!("tls13_cert_verify"), json!(null)] {
            let mut r2_bad = serde_json::to_vec(&json!({
                "key_id": "dnssec_zsk",
                "peer_node_id": r1j["node_id"],
                "peer_r_point_b64": r1j["r_point_b64"],
                "base_ot_sender_b64": r1j["base_ot_sender_b64"],
                "message_b64": BASE64.encode(&tls_preimage),
                "purpose": purpose_field,
            }))
            .unwrap();
            let (st, _) = nodes[0].handle_sign_r2(&mut r2_bad, false, None);
            assert!(st == 400 || st == 403);
        }

        // acme_jws finalize with CSR MUST fail closed when no TLS keys are loaded!
        let tls_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(tls.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let tls_spki = build_p256_spki_der(&tls_pk);
        let der_seq = |body: &[u8]| -> Vec<u8> {
            let mut out = vec![0x30];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else {
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        };
        let cri = der_seq(
            &[
                vec![0x02, 0x01, 0x00],
                vec![0x30, 0x00],
                tls_spki.clone(),
                vec![0xA0, 0x00],
            ]
            .concat(),
        );
        let csr_der = der_seq(&cri);
        let prot_b64 = BASE64URL_NOPAD
            .encode(br#"{"alg":"ES256","url":"https://acme.example/finalize"}"#);
        let pay_b64 = BASE64URL_NOPAD.encode(
            &serde_json::to_vec(&json!({ "csr": BASE64URL_NOPAD.encode(&csr_der) })).unwrap(),
        );
        let jws_input = format!("{prot_b64}.{pay_b64}");
        assert!(validate_acme_jws_preimage(jws_input.as_bytes(), &[], &BTreeSet::new()).is_err());
        assert!(validate_acme_jws_preimage(jws_input.as_bytes(), &[tls_spki], &BTreeSet::new()).is_ok());

        // 2. DKLS18/19 rejects compromised Party A signing different message hash (C-5)
        for (i, node) in nodes.iter().enumerate() {
            node.unseal_token(&tls.node_tokens[i].1).unwrap();
        }
        let th2: [u8; 32] = Sha256::digest(b"evil-other-transcript").into();
        let evil_preimage = build_tls13_server_cert_verify_preimage(&th2).unwrap();
        let mut b1 = serde_json::to_vec(&json!({"key_id": "tls_p256"})).unwrap();
        let (_, r1) = nodes[1].handle_sign_r1(&mut b1, false, None);
        let mut b2 = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1["node_id"],
            "peer_r_point_b64": r1["r_point_b64"],
            "base_ot_sender_b64": r1["base_ot_sender_b64"],
            "message_b64": BASE64.encode(&evil_preimage),
            "purpose": "tls13_cert_verify",
        }))
        .unwrap();
        let (s2, r2) = nodes[0].handle_sign_r2(&mut b2, false, None);
        assert_eq!(s2, 200);
        let mut b3 = serde_json::to_vec(&json!({
            "session_id": r1["session_id"],
            "key_id": "tls_p256",
            "peer_node_id": r2["node_id"],
            "peer_r_point_b64": r2["r_point_b64"],
            "base_ot_reply_b64": r2["base_ot_reply_b64"],
            "message_b64": BASE64.encode(&tls_preimage),
            "purpose": "tls13_cert_verify",
        }))
        .unwrap();
        let (s3, r3) = nodes[1].handle_sign_r3(&mut b3, false, None);
        assert_eq!(s3, 200);
        let mut b4 = serde_json::to_vec(&json!({
            "session_id": r2["session_id"],
            "iknp_matrix_b64": r3["iknp_matrix_b64"],
        }))
        .unwrap();
        let (s4, r4) = nodes[0].handle_sign_r4(&mut b4, false, None);
        assert_eq!(s4, 200);
        let mut b5 = serde_json::to_vec(&json!({
            "session_id": r3["session_id"],
            "dkls_proof_b64": r4["dkls_proof_b64"],
        }))
        .unwrap();
        let (s5, _) = nodes[1].handle_sign_r5(&mut b5, false, None);
        assert_eq!(s5, 400);

        // 3. End-to-end encrypted PSS refresh + encrypted pairwise-blinded recovery (C-6 / CRIT-02)
        // First verify fail-closed behavior when MONARCH_PSS_PEER_IDENTITIES is empty!
        let mut peer_pks = serde_json::Map::new();
        let mut peer_sigs = serde_json::Map::new();
        let mut peer_identities: BTreeMap<u16, [u8; 32]> = BTreeMap::new();
        for (i, node) in nodes.iter().enumerate() {
            let (st, tp) = node.handle_pss_transport_pubkey();
            assert_eq!(st, 200);
            peer_pks.insert((i + 1).to_string(), tp["transport_pubkey_hex"].clone());
            peer_sigs.insert((i + 1).to_string(), tp["transport_pubkey_sig_hex"].clone());
            let id_bytes: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(tp["identity_pubkey_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            peer_identities.insert((i + 1) as u16, id_bytes);
        }
        let mut unpinned_propose = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_transport_pubkeys": peer_pks,
            "peer_transport_pubkey_sigs": peer_sigs,
        }))
        .unwrap();
        assert_eq!(nodes[0].handle_pss_propose(&mut unpinned_propose, true).0, 403);

        // Pin real Ed25519 peer identities on all 3 nodes.
        for node in &nodes {
            node.set_pss_peer_identities(peer_identities.clone());
        }

        // Missing transport sigs MUST still fail closed (403).
        let mut unsigned_propose = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_transport_pubkeys": peer_pks,
        }))
        .unwrap();
        assert_eq!(nodes[0].handle_pss_propose(&mut unsigned_propose, true).0, 403);

        let mut proposals = Vec::new();
        for node in &nodes {
            let mut body = serde_json::to_vec(&json!({
                "key_id": "tls_p256",
                "peer_transport_pubkeys": peer_pks,
                "peer_transport_pubkey_sigs": peer_sigs,
            }))
            .unwrap();
            let (st, prop) = node.handle_pss_propose(&mut body, true);
            assert_eq!(st, 200);
            assert!(prop.get("deltas").is_none());
            assert!(prop.get("sealed_deltas").is_some());
            proposals.push(prop);
        }
        for (idx, node) in nodes.iter().enumerate() {
            let node_id_str = (idx + 1).to_string();
            let contribs: Vec<JsonValue> = proposals
                .iter()
                .map(|p| {
                    json!({
                        "sender_node_id": p["sender_node_id"],
                        "sender_transport_pubkey_hex": p["sender_transport_pubkey_hex"],
                        "sender_transport_pubkey_sig_hex": p["sender_transport_pubkey_sig_hex"],
                        "sealed_delta_b64": p["sealed_deltas"][&node_id_str],
                        "commitment_hex": p["commitment_hex"],
                    })
                })
                .collect();
            let mut apply_body = serde_json::to_vec(&json!({
                "key_id": "tls_p256",
                "expected_epoch": 1,
                "contributions": contribs,
            }))
            .unwrap();
            let (st, applied) = node.handle_pss_apply(&mut apply_body, true);
            assert_eq!(st, 200);
            assert_eq!(applied["pss_epoch"], 2);
        }

        // Wipe node 3 and recover via encrypted pairwise-blinded partials from nodes 1 & 2.
        nodes[2].seal_all();
        let pk1 = nodes[0].pss_transport_pubkey_hex();
        let sig1 = nodes[0].pss_transport_pubkey_sig_hex();
        let pk2 = nodes[1].pss_transport_pubkey_hex();
        let sig2 = nodes[1].pss_transport_pubkey_sig_hex();
        let pk3 = nodes[2].pss_transport_pubkey_hex();
        let sig3 = nodes[2].pss_transport_pubkey_sig_hex();

        let mut rp1_body = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "other_live_id": 2,
            "other_live_transport_pubkey_hex": pk2,
            "other_live_transport_pubkey_sig_hex": sig2,
            "target_node_id": 3,
            "target_transport_pubkey_hex": pk3,
            "target_transport_pubkey_sig_hex": sig3,
            "recovery_id": "rec-test-1",
        }))
        .unwrap();
        let (st1, rp1) = nodes[0].handle_pss_recover_partial(&mut rp1_body, true);
        assert_eq!(st1, 200);
        assert!(rp1.get("partial_hex").is_none());
        assert!(rp1.get("sealed_partial_b64").is_some());

        // Single-use recovery_id: replaying recover-partial with same recovery_id MUST fail (409).
        let mut rp1_replay = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "other_live_id": 2,
            "other_live_transport_pubkey_hex": pk2,
            "other_live_transport_pubkey_sig_hex": sig2,
            "target_node_id": 3,
            "target_transport_pubkey_hex": pk3,
            "target_transport_pubkey_sig_hex": sig3,
            "recovery_id": "rec-test-1",
        }))
        .unwrap();
        assert_eq!(nodes[0].handle_pss_recover_partial(&mut rp1_replay, true).0, 409);

        let mut rp2_body = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "other_live_id": 1,
            "other_live_transport_pubkey_hex": pk1,
            "other_live_transport_pubkey_sig_hex": sig1,
            "target_node_id": 3,
            "target_transport_pubkey_hex": pk3,
            "target_transport_pubkey_sig_hex": sig3,
            "recovery_id": "rec-test-1",
        }))
        .unwrap();
        let (st2, rp2) = nodes[1].handle_pss_recover_partial(&mut rp2_body, true);
        assert_eq!(st2, 200);
        assert!(rp2.get("partial_hex").is_none());

        // Cross-session recovery_id mismatch MUST fail AEAD decryption (400).
        let mut wrong_rec_id_body = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "node_id": 3,
            "threshold": 2,
            "max_signers": 3,
            "pss_epoch": 2,
            "recovery_id": "rec-test-OTHER",
            "group_pubkey_hex": rp1["group_pubkey_hex"],
            "partials": [
                {
                    "sender_node_id": rp1["sender_node_id"],
                    "sender_transport_pubkey_hex": rp1["sender_transport_pubkey_hex"],
                    "sender_transport_pubkey_sig_hex": rp1["sender_transport_pubkey_sig_hex"],
                    "verifying_share_hex": rp1["verifying_share_hex"],
                    "sealed_partial_b64": rp1["sealed_partial_b64"],
                },
                {
                    "sender_node_id": rp2["sender_node_id"],
                    "sender_transport_pubkey_hex": rp2["sender_transport_pubkey_hex"],
                    "sender_transport_pubkey_sig_hex": rp2["sender_transport_pubkey_sig_hex"],
                    "verifying_share_hex": rp2["verifying_share_hex"],
                    "sealed_partial_b64": rp2["sealed_partial_b64"],
                }
            ]
        }))
        .unwrap();
        assert_eq!(nodes[2].handle_pss_recover_install(&mut wrong_rec_id_body, true).0, 400);

        let inst_payload = json!({
            "key_id": "tls_p256",
            "node_id": 3,
            "threshold": 2,
            "max_signers": 3,
            "pss_epoch": 2,
            "recovery_id": "rec-test-1",
            "group_pubkey_hex": rp1["group_pubkey_hex"],
            "partials": [
                {
                    "sender_node_id": rp1["sender_node_id"],
                    "sender_transport_pubkey_hex": rp1["sender_transport_pubkey_hex"],
                    "sender_transport_pubkey_sig_hex": rp1["sender_transport_pubkey_sig_hex"],
                    "verifying_share_hex": rp1["verifying_share_hex"],
                    "sealed_partial_b64": rp1["sealed_partial_b64"],
                },
                {
                    "sender_node_id": rp2["sender_node_id"],
                    "sender_transport_pubkey_hex": rp2["sender_transport_pubkey_hex"],
                    "sender_transport_pubkey_sig_hex": rp2["sender_transport_pubkey_sig_hex"],
                    "verifying_share_hex": rp2["verifying_share_hex"],
                    "sealed_partial_b64": rp2["sealed_partial_b64"],
                }
            ]
        });
        let mut inst_body = serde_json::to_vec(&inst_payload).unwrap();
        let (sti, installed) = nodes[2].handle_pss_recover_install(&mut inst_body, true);
        assert_eq!(sti, 200);
        assert_eq!(installed["pss_epoch"], 2);

        // Replaying recover-install on an existing key at same/older epoch MUST fail (409).
        let mut replay_inst = serde_json::to_vec(&inst_payload).unwrap();
        assert_eq!(nodes[2].handle_pss_recover_install(&mut replay_inst, true).0, 409);

        // Existing key with mismatched node_id or group_pubkey at higher epoch MUST fail (409).
        let mut mismatch_node = inst_payload.clone();
        mismatch_node["pss_epoch"] = json!(3);
        mismatch_node["recovery_id"] = json!("rec-test-mismatch");
        mismatch_node["node_id"] = json!(1);
        mismatch_node["partials"][0]["sender_node_id"] = json!(3);
        let mut mismatch_node_body = serde_json::to_vec(&mismatch_node).unwrap();
        assert_eq!(
            nodes[2].handle_pss_recover_install(&mut mismatch_node_body, true).0,
            409
        );

        let mut mismatch_pk = inst_payload.clone();
        mismatch_pk["pss_epoch"] = json!(3);
        mismatch_pk["recovery_id"] = json!("rec-test-mismatch-pk");
        mismatch_pk["group_pubkey_hex"] = json!(dnssec.group_pubkey_hex);
        let mut mismatch_pk_body = serde_json::to_vec(&mismatch_pk).unwrap();
        assert_eq!(
            nodes[2].handle_pss_recover_install(&mut mismatch_pk_body, true).0,
            409
        );

        // Lag-recovery on a live lagging node (epoch 1 -> epoch 2) MUST succeed with valid
        // recovery_id, higher epoch, matching group_pubkey, and matching node_id!
        let lagging_node3 = MonarchP256State::default();
        lagging_node3.unseal_token(&tls.node_tokens[2].1).unwrap(); // epoch 1
        let mut lag_identities = peer_identities.clone();
        let (_, tp_lag3) = lagging_node3.handle_pss_transport_pubkey();
        let lag3_id_bytes: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(tp_lag3["identity_pubkey_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        lag_identities.insert(3, lag3_id_bytes);
        nodes[0].set_pss_peer_identities(lag_identities.clone());
        nodes[1].set_pss_peer_identities(lag_identities.clone());
        lagging_node3.set_pss_peer_identities(lag_identities);
        let pk_lag3 = lagging_node3.pss_transport_pubkey_hex();
        let sig_lag3 = lagging_node3.pss_transport_pubkey_sig_hex();

        let mut lrp1_body = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "other_live_id": 2,
            "other_live_transport_pubkey_hex": pk2,
            "other_live_transport_pubkey_sig_hex": sig2,
            "target_node_id": 3,
            "target_transport_pubkey_hex": pk_lag3,
            "target_transport_pubkey_sig_hex": sig_lag3,
            "recovery_id": "rec-lag-upgrade-1",
        }))
        .unwrap();
        let (lst1, lrp1) = nodes[0].handle_pss_recover_partial(&mut lrp1_body, true);
        assert_eq!(lst1, 200);
        let mut lrp2_body = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "other_live_id": 1,
            "other_live_transport_pubkey_hex": pk1,
            "other_live_transport_pubkey_sig_hex": sig1,
            "target_node_id": 3,
            "target_transport_pubkey_hex": pk_lag3,
            "target_transport_pubkey_sig_hex": sig_lag3,
            "recovery_id": "rec-lag-upgrade-1",
        }))
        .unwrap();
        let (lst2, lrp2) = nodes[1].handle_pss_recover_partial(&mut lrp2_body, true);
        assert_eq!(lst2, 200);
        let mut lag_inst = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "node_id": 3,
            "threshold": 2,
            "max_signers": 3,
            "pss_epoch": 2,
            "recovery_id": "rec-lag-upgrade-1",
            "group_pubkey_hex": lrp1["group_pubkey_hex"],
            "partials": [
                {
                    "sender_node_id": lrp1["sender_node_id"],
                    "sender_transport_pubkey_hex": lrp1["sender_transport_pubkey_hex"],
                    "sender_transport_pubkey_sig_hex": lrp1["sender_transport_pubkey_sig_hex"],
                    "verifying_share_hex": lrp1["verifying_share_hex"],
                    "sealed_partial_b64": lrp1["sealed_partial_b64"],
                },
                {
                    "sender_node_id": lrp2["sender_node_id"],
                    "sender_transport_pubkey_hex": lrp2["sender_transport_pubkey_hex"],
                    "sender_transport_pubkey_sig_hex": lrp2["sender_transport_pubkey_sig_hex"],
                    "verifying_share_hex": lrp2["verifying_share_hex"],
                    "sealed_partial_b64": lrp2["sealed_partial_b64"],
                }
            ]
        }))
        .unwrap();
        let (lsti, lag_installed) = lagging_node3.handle_pss_recover_install(&mut lag_inst, true);
        assert_eq!(lsti, 200);
        assert_eq!(lag_installed["pss_epoch"], 2);
    }

    #[test]
    fn acme_jws_accepts_explicit_spki_sha256_pin_and_rejects_unpinned() {
        let shares = p256_shamir_keygen_dealer(2, 3).unwrap();
        let spki = build_p256_spki_der(shares[0].group_pubkey());
        let spki_hash: [u8; 32] = Sha256::digest(&spki).into();

        // Build minimal DER PKCS#10 CSR: SEQUENCE { SEQUENCE { INTEGER 0, SEQUENCE {}, SPKI }, ... }
        let mut cri_body = vec![0x02, 0x01, 0x00, 0x30, 0x00];
        cri_body.extend_from_slice(&spki);
        let mut cri = vec![0x30, cri_body.len() as u8];
        cri.extend_from_slice(&cri_body);
        let mut csr_body = cri;
        csr_body.extend_from_slice(&[0x30, 0x00, 0x03, 0x01, 0x00]);
        let mut csr = vec![0x30, csr_body.len() as u8];
        csr.extend_from_slice(&csr_body);

        let prot = BASE64URL_NOPAD.encode(br#"{"alg":"ES256","url":"https://acme.example/finalize"}"#);
        let payload = BASE64URL_NOPAD.encode(
            serde_json::to_vec(&json!({ "csr": BASE64URL_NOPAD.encode(&csr) })).unwrap().as_slice(),
        );
        let signing_input = format!("{prot}.{payload}");

        // Fail closed when neither loaded keys nor extra hashes contain the SPKI.
        let err = validate_acme_jws_preimage(
            signing_input.as_bytes(),
            &[],
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert_eq!(err.0, 403);

        // Succeeds when explicitly pinned via SHA-256 hash.
        let mut pinned = BTreeSet::new();
        pinned.insert(spki_hash);
        assert!(
            validate_acme_jws_preimage(signing_input.as_bytes(), &[], &pinned).is_ok()
        );
    }

    #[test]
    fn acme_jws_blocks_case_folded_csr_duplicate_keys_non_objects_and_keychange() {
        let allowed_shares = p256_shamir_keygen_dealer(2, 3).unwrap();
        let rogue_shares = p256_shamir_keygen_dealer(2, 3).unwrap();
        let allowed_spki = build_p256_spki_der(allowed_shares[0].group_pubkey());
        let rogue_spki = build_p256_spki_der(rogue_shares[0].group_pubkey());

        let make_csr = |spki: &[u8]| -> Vec<u8> {
            let mut cri_body = vec![0x02, 0x01, 0x00, 0x30, 0x00];
            cri_body.extend_from_slice(spki);
            let mut cri = vec![0x30, cri_body.len() as u8];
            cri.extend_from_slice(&cri_body);
            let mut csr_body = cri;
            csr_body.extend_from_slice(&[0x30, 0x00, 0x03, 0x01, 0x00]);
            let mut csr = vec![0x30, csr_body.len() as u8];
            csr.extend_from_slice(&csr_body);
            csr
        };

        let allowed_csr_b64 = BASE64URL_NOPAD.encode(&make_csr(&allowed_spki));
        let rogue_csr_b64 = BASE64URL_NOPAD.encode(&make_csr(&rogue_spki));
        let prot_ok =
            BASE64URL_NOPAD.encode(br#"{"alg":"ES256","url":"https://acme.example/finalize"}"#);

        // 1. Case-folded "CSR" / "Csr" MUST be rejected fail-closed!
        for key in ["CSR", "Csr", "cSr"] {
            let raw_payload = format!(r#"{{"{key}":"{rogue_csr_b64}"}}"#);
            let jws = format!("{prot_ok}.{}", BASE64URL_NOPAD.encode(raw_payload.as_bytes()));
            assert!(
                validate_acme_jws_preimage(jws.as_bytes(), std::slice::from_ref(&allowed_spki), &BTreeSet::new())
                    .is_err(),
                "expected rejection for case-folded key {key}"
            );
        }

        // 2. Duplicate "csr" or case-colliding ("csr" + "CSR") keys MUST be rejected!
        let dup_same = format!(r#"{{"csr":"{allowed_csr_b64}","csr":"{rogue_csr_b64}"}}"#);
        let dup_jws = format!("{prot_ok}.{}", BASE64URL_NOPAD.encode(dup_same.as_bytes()));
        assert!(
            validate_acme_jws_preimage(dup_jws.as_bytes(), std::slice::from_ref(&allowed_spki), &BTreeSet::new())
                .is_err()
        );
        let dup_case = format!(r#"{{"csr":"{allowed_csr_b64}","CSR":"{rogue_csr_b64}"}}"#);
        let dup_case_jws = format!("{prot_ok}.{}", BASE64URL_NOPAD.encode(dup_case.as_bytes()));
        assert!(
            validate_acme_jws_preimage(
                dup_case_jws.as_bytes(),
                std::slice::from_ref(&allowed_spki),
                &BTreeSet::new()
            )
            .is_err()
        );

        // 3. Non-object payloads and non-string csr values MUST be rejected!
        for bad_pay in [r#"[]"#, r#""string""#, r#"123"#, r#"true"#, r#"{"csr":null}"#, r#"{"csr":123}"#] {
            let jws = format!("{prot_ok}.{}", BASE64URL_NOPAD.encode(bad_pay.as_bytes()));
            assert!(
                validate_acme_jws_preimage(jws.as_bytes(), std::slice::from_ref(&allowed_spki), &BTreeSet::new())
                    .is_err()
            );
        }

        // 4. RFC 8555 keyChange URLs (raw, mixed-case, percent-encoded) MUST be rejected!
        for url in [
            "https://acme-v02.api.letsencrypt.org/acme/key-change",
            "https://acme.example/acme/Key-Change",
            "https://acme.example/acme/keyChange",
            "https://acme.example/acme/key%2dchange",
            "https://acme.example/acme/key%43hange",
        ] {
            let prot = BASE64URL_NOPAD
                .encode(format!(r#"{{"alg":"ES256","url":"{url}"}}"#).as_bytes());
            let jws = format!("{prot}.");
            assert!(
                validate_acme_jws_preimage(jws.as_bytes(), std::slice::from_ref(&allowed_spki), &BTreeSet::new())
                    .is_err(),
                "expected keyChange URL block for {url}"
            );
        }

        // 5. keyChange & nested JWS payload keys MUST be rejected even on benign URLs!
        for bad_pay in [
            r#"{"account":"https://acme.example/acct/1","oldKey":{"kty":"EC"}}"#,
            r#"{"protected":"abc","payload":"def","signature":"ghi"}"#,
            r#"{"externalAccountBinding":{"protected":"a"}}"#,
            r#"{"unknownField":"value"}"#,
        ] {
            let jws = format!("{prot_ok}.{}", BASE64URL_NOPAD.encode(bad_pay.as_bytes()));
            assert!(
                validate_acme_jws_preimage(jws.as_bytes(), std::slice::from_ref(&allowed_spki), &BTreeSet::new())
                    .is_err()
            );
        }

        // 6. Legitimate POST-as-GET (empty payload), newOrder, newAccount, and allowed finalize CSR succeed.
        let post_as_get = format!("{prot_ok}.");
        assert!(
            validate_acme_jws_preimage(
                post_as_get.as_bytes(),
                std::slice::from_ref(&allowed_spki),
                &BTreeSet::new()
            )
            .is_ok()
        );
        let new_order_pay = BASE64URL_NOPAD
            .encode(br#"{"identifiers":[{"type":"dns","value":"elektrine.com"}]}"#);
        let new_order = format!("{prot_ok}.{new_order_pay}");
        assert!(
            validate_acme_jws_preimage(
                new_order.as_bytes(),
                std::slice::from_ref(&allowed_spki),
                &BTreeSet::new()
            )
            .is_ok()
        );
        let good_finalize = format!(
            "{prot_ok}.{}",
            BASE64URL_NOPAD.encode(format!(r#"{{"csr":"{allowed_csr_b64}"}}"#).as_bytes())
        );
        assert!(
            validate_acme_jws_preimage(good_finalize.as_bytes(), &[allowed_spki], &BTreeSet::new())
                .is_ok()
        );
    }

    #[test]
    fn h12_p256_pss_enforces_quorum_self_contribution_and_stateful_idempotent_propose() {
        let ceremony = generate_p256_ceremony("tls_p256_h12", 2, 3).unwrap();
        let nodes: Vec<MonarchP256State> = ceremony
            .node_tokens
            .iter()
            .map(|(_, tok)| {
                let s = MonarchP256State::default();
                s.unseal_token(tok).unwrap();
                s
            })
            .collect();

        let mut peer_pks = serde_json::Map::new();
        let mut peer_sigs = serde_json::Map::new();
        let mut peer_identities: BTreeMap<u16, [u8; 32]> = BTreeMap::new();
        for (i, node) in nodes.iter().enumerate() {
            let (_, tp) = node.handle_pss_transport_pubkey();
            peer_pks.insert((i + 1).to_string(), tp["transport_pubkey_hex"].clone());
            peer_sigs.insert((i + 1).to_string(), tp["transport_pubkey_sig_hex"].clone());
            let id_bytes: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(tp["identity_pubkey_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            peer_identities.insert((i + 1) as u16, id_bytes);
        }
        for node in &nodes {
            node.set_pss_peer_identities(peer_identities.clone());
        }

        // Propose on nodes 1 and 2 (NOT node 3 yet).
        let propose_one = |node: &MonarchP256State| {
            let mut body = serde_json::to_vec(&json!({
                "key_id": "tls_p256_h12",
                "peer_transport_pubkeys": peer_pks,
                "peer_transport_pubkey_sigs": peer_sigs,
            }))
            .unwrap();
            node.handle_pss_propose(&mut body, true)
        };

        let (st1, p1_a) = propose_one(&nodes[0]);
        assert_eq!(st1, 200);
        // Idempotent retry for same (key_id, target_epoch=2) returns identical commitment & sealed_deltas.
        let (st1_retry, p1_b) = propose_one(&nodes[0]);
        assert_eq!(st1_retry, 200);
        assert_eq!(p1_a["commitment_hex"], p1_b["commitment_hex"]);
        assert_eq!(p1_a["sealed_deltas"], p1_b["sealed_deltas"]);

        let (st2, p2) = propose_one(&nodes[1]);
        assert_eq!(st2, 200);

        let make_contrib = |p: &JsonValue, recv_id: &str| {
            json!({
                "sender_node_id": p["sender_node_id"],
                "sender_transport_pubkey_hex": p["sender_transport_pubkey_hex"],
                "sender_transport_pubkey_sig_hex": p["sender_transport_pubkey_sig_hex"],
                "sealed_delta_b64": p["sealed_deltas"][recv_id],
                "commitment_hex": p["commitment_hex"],
            })
        };

        // 1. Fewer than threshold (< 2) contributions MUST be rejected (400).
        let mut under_quorum = serde_json::to_vec(&json!({
            "key_id": "tls_p256_h12",
            "expected_epoch": 1,
            "contributions": [make_contrib(&p1_a, "1")],
        }))
        .unwrap();
        assert_eq!(nodes[0].handle_pss_apply(&mut under_quorum, true).0, 400);

        // 2. Missing self-contribution (nodes 1 & 2 applied on node 3) MUST be rejected (400).
        let mut missing_self = serde_json::to_vec(&json!({
            "key_id": "tls_p256_h12",
            "expected_epoch": 1,
            "contributions": [make_contrib(&p1_a, "3"), make_contrib(&p2, "3")],
        }))
        .unwrap();
        assert_eq!(nodes[2].handle_pss_apply(&mut missing_self, true).0, 400);

        // 3. Forged self-contribution (fresh random contribution not matching cached proposal) MUST be rejected (400).
        let rogue_self = p256_pss_generate_contribution(1, 3).unwrap();
        let pk1_bytes: [u8; 32] = HEXLOWER
            .decode(nodes[0].pss_transport_pubkey_hex().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let rogue_sealed = pss_seal_scalar(
            &nodes[0].pss_transport_kp,
            &pk1_bytes,
            "p256_pss",
            "tls_p256_h12",
            2,
            1,
            1,
            &rogue_self.deltas[0].1,
        )
        .unwrap();
        let mut forged_self = serde_json::to_vec(&json!({
            "key_id": "tls_p256_h12",
            "expected_epoch": 1,
            "contributions": [
                {
                    "sender_node_id": 1,
                    "sender_transport_pubkey_hex": nodes[0].pss_transport_pubkey_hex(),
                    "sender_transport_pubkey_sig_hex": nodes[0].pss_transport_pubkey_sig_hex(),
                    "sealed_delta_b64": BASE64.encode(&rogue_sealed),
                    "commitment_hex": HEXLOWER.encode(&rogue_self.commitment),
                },
                make_contrib(&p2, "1"),
            ],
        }))
        .unwrap();
        assert_eq!(nodes[0].handle_pss_apply(&mut forged_self, true).0, 400);

        // 4. Valid apply with >= threshold including matching self-contribution succeeds and clears cache.
        let mut valid_apply = serde_json::to_vec(&json!({
            "key_id": "tls_p256_h12",
            "expected_epoch": 1,
            "contributions": [make_contrib(&p1_a, "1"), make_contrib(&p2, "1")],
        }))
        .unwrap();
        let (st_ok, resp_ok) = nodes[0].handle_pss_apply(&mut valid_apply, true);
        assert_eq!(st_ok, 200);
        assert_eq!(resp_ok["pss_epoch"], 2);

        // 5. After epoch advances to 2, calling propose generates a brand-new proposal for target_epoch=3.
        let (st_next, p1_next) = propose_one(&nodes[0]);
        assert_eq!(st_next, 200);
        assert_eq!(p1_next["target_epoch"], 3);
        assert_ne!(p1_next["commitment_hex"], p1_a["commitment_hex"]);
    }
}
