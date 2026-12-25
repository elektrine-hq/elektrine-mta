//! Monarch-Gated Boot (Operator-Gated UKI Unseal + CHIP_ID Pinning + Unexpected Reboot Quarantine).
//!
//! Security model:
//! - Every Measured Boot UKI (`edge`, `mx`, `monarch`, `maid`) splits its `ELKRAW01`
//!   disk unseal key into two halves:
//!     1. Half 1 derived locally from the AMD SEV-SNP CPU (`SNP_GET_DERIVED_KEY`).
//!     2. Half 2 held exclusively in Monarch locked RAM (never stored on the target UKI's disk).
//! - When a node boots, it generates a fresh RAM-only ephemeral Ed25519 `boot_pubkey`
//!   and an ephemeral X25519 keypair, and calls `POST /api/v1/boot-gate/unseal`.
//! - Monarch releases Half 2 (encrypted end-to-end to the booting enclave's X25519 pubkey)
//!   ONLY if:
//!     1. A fresh, single-use, operator-signed Ed25519 Boot Ticket (TTL <= 600s) is present.
//!     2. The node's reported SEV-SNP `chip_id_hex` matches the pinned `CHIP_ID` (if pinned).
//!     3. The node's `measurement_hex` matches the Boot Ticket's expected measurement.
//! - Any unexpected reboot (no valid Boot Ticket, replayed ticket, `CHIP_ID` mismatch,
//!   or heartbeat boot-key swap) IMMEDIATELY quarantines the node, returns HTTP 403
//!   with `"action": "halt"`, and records a quarantine reason for DNS/transparency eviction.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    FrostDkgTransportKeypair, frost_dkg_seal_share, verify_ed25519_strict_bytes, zeroize_with_fence,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MAX_BOOT_GATE_NODES: usize = 64;
pub const MAX_BOOT_TICKET_TTL_SECS: u64 = 600;
pub const MAX_USED_TICKET_NONCES: usize = 4_096;
pub const MAX_BOOT_LOG_ENTRIES: usize = 512;
pub const HEARTBEAT_MAX_SKEW_SECS: u64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootGateEnforcementMode {
    /// Logs unplanned reboots into the Boot Transparency Log and warns,
    /// without halting or quarantining the node (safe default to prevent accidental lockouts).
    Observe,
    /// Strictly quarantines and halts any node that reboots without a valid single-use
    /// operator-signed Boot Ticket or with a mismatched SEV-SNP CHIP_ID.
    Enforce,
}

impl BootGateEnforcementMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }
}

/// Append-only, hash-chained Boot Transparency Log entry ("CT for server reboots").
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootTransparencyEntry {
    pub seq: u64,
    pub event: String,
    pub node_id: String,
    pub measurement_hex: String,
    pub chip_id_sha256_hex: String,
    pub boot_pubkey_hex: String,
    pub reason: String,
    pub timestamp_unix: u64,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BootGateNodeRecord {
    node_id: String,
    pinned_chip_id_hex: Option<String>,
    active_boot_pubkey_hex: Option<String>,
    expected_measurement_hex: Option<String>,
    #[serde(skip)]
    unseal_half: Option<Zeroizing<[u8; 32]>>,
    last_heartbeat_unix: Option<u64>,
    last_authorized_boot_unix: Option<u64>,
    quarantined: bool,
    quarantine_reason: Option<String>,
    quarantined_at_unix: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedBootGateState {
    nodes: BTreeMap<String, BootGateNodeRecord>,
    used_nonces: Vec<String>,
    #[serde(default)]
    boot_log: Vec<BootTransparencyEntry>,
    #[serde(default)]
    next_boot_log_seq: u64,
}

struct BootGateInner {
    nodes: BTreeMap<String, BootGateNodeRecord>,
    used_nonces: HashSet<String>,
    boot_log: Vec<BootTransparencyEntry>,
    next_boot_log_seq: u64,
}

pub struct MonarchBootGateState {
    operator_pubkey: Option<[u8; 32]>,
    state_file: Option<PathBuf>,
    enforcement_mode: BootGateEnforcementMode,
    inner: Mutex<BootGateInner>,
}

impl Default for MonarchBootGateState {
    fn default() -> Self {
        Self::from_env()
    }
}

impl MonarchBootGateState {
    pub fn from_env() -> Self {
        let operator_pubkey = std::env::var("MONARCH_BOOT_GATE_OPERATOR_PUBKEY_HEX")
            .ok()
            .and_then(|raw| decode_fixed_hex::<32>(&raw).ok());
        let state_file = std::env::var("MONARCH_BOOT_GATE_STATE_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let mode = match std::env::var("MONARCH_BOOT_GATE_ENFORCEMENT_MODE")
            .unwrap_or_else(|_| "observe".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "enforce" | "strict" => BootGateEnforcementMode::Enforce,
            _ => BootGateEnforcementMode::Observe,
        };
        Self::new_with_mode(operator_pubkey, state_file, mode)
    }

    pub fn new(operator_pubkey: Option<[u8; 32]>, state_file: Option<PathBuf>) -> Self {
        Self::new_with_mode(operator_pubkey, state_file, BootGateEnforcementMode::Enforce)
    }

    pub fn new_with_mode(
        operator_pubkey: Option<[u8; 32]>,
        state_file: Option<PathBuf>,
        enforcement_mode: BootGateEnforcementMode,
    ) -> Self {
        let persisted: PersistedBootGateState = state_file
            .as_ref()
            .and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let used_nonces = persisted.used_nonces.into_iter().collect();
        let next_boot_log_seq = persisted
            .next_boot_log_seq
            .max(persisted.boot_log.last().map(|e| e.seq).unwrap_or(0));
        Self {
            operator_pubkey,
            state_file,
            enforcement_mode,
            inner: Mutex::new(BootGateInner {
                nodes: persisted.nodes,
                used_nonces,
                boot_log: persisted.boot_log,
                next_boot_log_seq,
            }),
        }
    }

    fn persist(&self, inner: &BootGateInner) {
        if let Some(ref path) = self.state_file {
            let payload = PersistedBootGateState {
                nodes: inner.nodes.clone(),
                used_nonces: inner.used_nonces.iter().cloned().collect(),
                boot_log: inner.boot_log.clone(),
                next_boot_log_seq: inner.next_boot_log_seq,
            };
            if let Ok(bytes) = serde_json::to_vec(&payload) {
                let tmp = path.with_extension("tmp");
                if fs::write(&tmp, &bytes).is_ok() {
                    let _ = fs::rename(&tmp, path);
                }
            }
        }
    }

    pub fn compute_boot_log_entry_hash(
        seq: u64,
        prev_hash_hex: &str,
        event: &str,
        node_id: &str,
        measurement_hex: &str,
        chip_id_sha256_hex: &str,
        boot_pubkey_hex: &str,
        reason: &str,
        timestamp_unix: u64,
    ) -> String {
        let canonical = format!(
            "elektrine-boot-log-v1\n{seq}\n{prev_hash_hex}\n{event}\n{node_id}\n{measurement_hex}\n{chip_id_sha256_hex}\n{boot_pubkey_hex}\n{reason}\n{timestamp_unix}\n"
        );
        HEXLOWER.encode(&Sha256::digest(canonical.as_bytes()))
    }

    fn append_boot_log(
        inner: &mut BootGateInner,
        event: &str,
        node_id: &str,
        measurement_hex: &str,
        chip_id_bytes: &[u8; 64],
        boot_pubkey_hex: &str,
        reason: &str,
        timestamp_unix: u64,
    ) -> BootTransparencyEntry {
        let prev_hash_hex = inner
            .boot_log
            .last()
            .map(|e| e.entry_hash_hex.clone())
            .unwrap_or_else(|| "0".repeat(64));
        inner.next_boot_log_seq = inner.next_boot_log_seq.saturating_add(1);
        let seq = inner.next_boot_log_seq;
        let chip_id_sha256_hex = HEXLOWER.encode(&Sha256::digest(chip_id_bytes));
        let clean_reason: String = reason
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | ' '))
            .take(96)
            .collect();
        let entry_hash_hex = Self::compute_boot_log_entry_hash(
            seq,
            &prev_hash_hex,
            event,
            node_id,
            measurement_hex,
            &chip_id_sha256_hex,
            boot_pubkey_hex,
            &clean_reason,
            timestamp_unix,
        );
        let entry = BootTransparencyEntry {
            seq,
            event: event.to_string(),
            node_id: node_id.to_string(),
            measurement_hex: measurement_hex.to_string(),
            chip_id_sha256_hex,
            boot_pubkey_hex: boot_pubkey_hex.to_string(),
            reason: clean_reason,
            timestamp_unix,
            prev_hash_hex,
            entry_hash_hex,
        };
        if inner.boot_log.len() >= MAX_BOOT_LOG_ENTRIES {
            inner.boot_log.remove(0);
        }
        inner.boot_log.push(entry.clone());
        entry
    }

    /// Canonical operator boot-ticket preimage signed by the offline Ed25519 operator key.
    pub fn canonical_boot_ticket_payload(
        node_id: &str,
        measurement_hex: &str,
        chip_id_hex: &str,
        nonce_hex: &str,
        expires_at: u64,
    ) -> String {
        format!(
            "elektrine-monarch-boot-ticket-v1\nnode_id={}\nmeasurement={}\nchip_id={}\nnonce={}\nexpires_at={}\n",
            node_id.trim(),
            measurement_hex.trim().to_ascii_lowercase(),
            chip_id_hex.trim().to_ascii_lowercase(),
            nonce_hex.trim().to_ascii_lowercase(),
            expires_at,
        )
    }

    /// Canonical heartbeat preimage signed by the UKI's RAM-only ephemeral boot key.
    pub fn canonical_heartbeat_payload(node_id: &str, timestamp: u64, epoch_beacon: &str) -> String {
        format!(
            "elektrine-boot-hb-v1:{}:{}:{}",
            node_id.trim(),
            timestamp,
            epoch_beacon.trim()
        )
    }

    pub fn populate_status_fields(&self, status_obj: &mut JsonValue) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let quarantined_nodes: Vec<String> = inner
            .nodes
            .values()
            .filter(|n| n.quarantined)
            .map(|n| n.node_id.clone())
            .collect();
        if let Some(map) = status_obj.as_object_mut() {
            map.insert(
                "boot_gate_enabled".to_string(),
                json!(self.operator_pubkey.is_some()),
            );
            map.insert(
                "boot_gate_enforcement_mode".to_string(),
                json!(self.enforcement_mode.as_str()),
            );
            map.insert("boot_gate_nodes".to_string(), json!(inner.nodes.len()));
            map.insert(
                "boot_gate_log_entries".to_string(),
                json!(inner.boot_log.len()),
            );
            map.insert(
                "boot_gate_quarantined_nodes".to_string(),
                json!(quarantined_nodes),
            );
        }
    }

    /// Admin-only (`POST /api/v1/boot-gate/register`): loads Half 2 of a UKI's disk
    /// unseal key into Monarch locked RAM, pins its SEV-SNP `CHIP_ID`, and optionally
    /// clears an existing quarantine after operator investigation.
    pub fn handle_register(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (403, json!({ "error": "boot-gate register requires admin peer" }));
        }
        #[derive(Deserialize)]
        struct RegisterReq {
            node_id: String,
            unseal_half_hex: String,
            #[serde(default)]
            pinned_chip_id_hex: Option<String>,
            #[serde(default)]
            expected_measurement_hex: Option<String>,
            #[serde(default)]
            clear_quarantine: bool,
        }
        let parsed: Result<RegisterReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let mut req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for boot-gate register" })),
        };
        let node_id = req.node_id.trim().to_string();
        if !valid_node_id(&node_id) {
            zeroize_with_fence(&mut req.unseal_half_hex);
            return (400, json!({ "error": "invalid node_id" }));
        }
        let Ok(half_arr) = decode_fixed_hex::<32>(&req.unseal_half_hex) else {
            zeroize_with_fence(&mut req.unseal_half_hex);
            return (400, json!({ "error": "unseal_half_hex must be 32 bytes (64 hex chars)" }));
        };
        zeroize_with_fence(&mut req.unseal_half_hex);

        let pinned_chip = match req.pinned_chip_id_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match decode_fixed_hex::<64>(raw) {
                Ok(b) => Some(HEXLOWER.encode(&b)),
                Err(_) => return (400, json!({ "error": "pinned_chip_id_hex must be 64 bytes (128 hex chars)" })),
            },
            None => None,
        };
        let expected_meas = match req
            .expected_measurement_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match decode_fixed_hex::<48>(raw) {
                Ok(b) => Some(HEXLOWER.encode(&b)),
                Err(_) => {
                    return (
                        400,
                        json!({ "error": "expected_measurement_hex must be 48 bytes (96 hex chars)" }),
                    );
                }
            },
            None => None,
        };

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.nodes.contains_key(&node_id) && inner.nodes.len() >= MAX_BOOT_GATE_NODES {
            return (400, json!({ "error": "maximum boot-gate nodes reached" }));
        }
        let entry = inner
            .nodes
            .entry(node_id.clone())
            .or_insert_with(|| BootGateNodeRecord {
                node_id: node_id.clone(),
                pinned_chip_id_hex: None,
                active_boot_pubkey_hex: None,
                expected_measurement_hex: None,
                unseal_half: None,
                last_heartbeat_unix: None,
                last_authorized_boot_unix: None,
                quarantined: false,
                quarantine_reason: None,
                quarantined_at_unix: None,
            });
        entry.unseal_half = Some(Zeroizing::new(half_arr));
        if pinned_chip.is_some() {
            entry.pinned_chip_id_hex = pinned_chip;
        }
        if expected_meas.is_some() {
            entry.expected_measurement_hex = expected_meas;
        }
        if req.clear_quarantine {
            entry.quarantined = false;
            entry.quarantine_reason = None;
            entry.quarantined_at_unix = None;
        }
        let resp = json!({
            "ok": true,
            "node_id": entry.node_id,
            "pinned_chip_id_hex": entry.pinned_chip_id_hex,
            "quarantined": entry.quarantined,
        });
        self.persist(&inner);
        (200, resp)
    }

    /// Boot-time unseal gate (`POST /api/v1/boot-gate/unseal`):
    /// Refuses Half 2 and immediately quarantines any node that boots without a fresh,
    /// single-use operator-signed Boot Ticket or with a mismatched SEV-SNP `CHIP_ID`.
    pub fn handle_unseal(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct BootTicketWire {
            nonce_hex: String,
            expires_at: u64,
            signature_hex: String,
            #[serde(default)]
            reason: Option<String>,
        }
        #[derive(Deserialize)]
        struct BootUnsealReq {
            node_id: String,
            measurement_hex: String,
            chip_id_hex: String,
            boot_pubkey_hex: String,
            x25519_pubkey_hex: String,
            #[serde(default)]
            ticket: Option<BootTicketWire>,
        }
        let parsed: Result<BootUnsealReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for boot-gate unseal" })),
        };
        let Some(op_pk) = self.operator_pubkey else {
            return (
                503,
                json!({ "error": "MONARCH_BOOT_GATE_OPERATOR_PUBKEY_HEX is not configured" }),
            );
        };

        let node_id = req.node_id.trim();
        let Ok(meas_bytes) = decode_fixed_hex::<48>(&req.measurement_hex) else {
            return (400, json!({ "error": "measurement_hex must be 48 bytes" }));
        };
        let meas_hex = HEXLOWER.encode(&meas_bytes);
        let Ok(chip_bytes) = decode_fixed_hex::<64>(&req.chip_id_hex) else {
            return (400, json!({ "error": "chip_id_hex must be 64 bytes" }));
        };
        let chip_hex = HEXLOWER.encode(&chip_bytes);
        let Ok(boot_pk_bytes) = decode_fixed_hex::<32>(&req.boot_pubkey_hex) else {
            return (400, json!({ "error": "boot_pubkey_hex must be 32 bytes" }));
        };
        let boot_pk_hex = HEXLOWER.encode(&boot_pk_bytes);
        let Ok(recipient_x25519) = decode_fixed_hex::<32>(&req.x25519_pubkey_hex) else {
            return (400, json!({ "error": "x25519_pubkey_hex must be 32 bytes" }));
        };

        let now = unix_now_secs();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(_) = inner.nodes.get(node_id) else {
            return (
                404,
                json!({ "error": "node_id not registered in Monarch boot-gate", "action": "halt" }),
            );
        };

        // Evaluate all Boot-Gate invariants (CHIP_ID pin, measurement pin, fresh single-use
        // operator-signed Ed25519 Boot Ticket) and collect any violation reason.
        let mut ticket_reason = "planned_boot".to_string();
        let mut ticket_nonce_to_burn: Option<String> = None;
        let violation: Option<&'static str> = {
            let entry = inner.nodes.get(node_id).unwrap();
            if entry
                .pinned_chip_id_hex
                .as_ref()
                .is_some_and(|pinned| pinned != &chip_hex)
            {
                Some("chip_id_mismatch")
            } else if entry
                .expected_measurement_hex
                .as_ref()
                .is_some_and(|expected_m| expected_m != &meas_hex)
            {
                Some("measurement_mismatch")
            } else if let Some(ref ticket) = req.ticket {
                if let Some(ref r) = ticket.reason
                    && !r.trim().is_empty()
                {
                    ticket_reason = r.trim().to_string();
                }
                match (
                    decode_fixed_hex::<16>(&ticket.nonce_hex),
                    decode_fixed_hex::<64>(&ticket.signature_hex),
                ) {
                    (Err(_), _) => Some("invalid_boot_ticket_nonce"),
                    (_, Err(_)) => Some("invalid_boot_ticket_signature_encoding"),
                    (Ok(nonce_bytes), Ok(sig_bytes)) => {
                        let nonce_hex = HEXLOWER.encode(&nonce_bytes);
                        if ticket.expires_at < now
                            || ticket.expires_at.saturating_sub(now) > MAX_BOOT_TICKET_TTL_SECS
                        {
                            Some("expired_or_excessive_boot_ticket_ttl")
                        } else {
                            let canonical = Self::canonical_boot_ticket_payload(
                                node_id,
                                &meas_hex,
                                &chip_hex,
                                &nonce_hex,
                                ticket.expires_at,
                            );
                            if verify_ed25519_strict_bytes(&op_pk, canonical.as_bytes(), &sig_bytes)
                                .is_err()
                            {
                                Some("invalid_boot_ticket_signature")
                            } else if inner.used_nonces.contains(&nonce_hex) {
                                Some("replayed_boot_ticket")
                            } else {
                                ticket_nonce_to_burn = Some(nonce_hex);
                                None
                            }
                        }
                    }
                }
            } else {
                Some("unexpected_reboot_without_boot_ticket")
            }
        };

        if let Some(reason) = violation
            && self.enforcement_mode == BootGateEnforcementMode::Enforce
        {
            let log_entry = Self::append_boot_log(
                &mut inner,
                "quarantined",
                node_id,
                &meas_hex,
                &chip_bytes,
                &boot_pk_hex,
                reason,
                now,
            );
            let entry = inner.nodes.get_mut(node_id).unwrap();
            entry.quarantined = true;
            entry.quarantine_reason = Some(reason.to_string());
            entry.quarantined_at_unix = Some(now);
            self.persist(&inner);
            return (
                403,
                json!({
                    "ok": false,
                    "quarantined": true,
                    "reason": reason,
                    "action": "halt",
                    "enforcement_mode": "enforce",
                    "boot_log_seq": log_entry.seq,
                    "boot_log_entry_hash_hex": log_entry.entry_hash_hex,
                }),
            );
        }

        let Some(ref half) = inner.nodes.get(node_id).unwrap().unseal_half else {
            return (
                409,
                json!({
                    "ok": false,
                    "error": "Monarch does not currently hold unseal_half in RAM for this node",
                    "action": "halt",
                }),
            );
        };
        let half_copy = Zeroizing::new(**half);

        // Encrypt Half 2 end-to-end to the booting enclave's ephemeral X25519 key!
        let Ok(eph_kp) = FrostDkgTransportKeypair::generate() else {
            return (500, json!({ "error": "OS entropy unavailable" }));
        };
        let Ok((aead_nonce, ciphertext)) = frost_dkg_seal_share(
            &eph_kp,
            &recipient_x25519,
            &format!("boot_gate:{node_id}"),
            0,
            1,
            &half_copy,
        ) else {
            return (400, json!({ "error": "invalid enclave x25519_pubkey_hex" }));
        };

        if let Some(nonce_hex) = ticket_nonce_to_burn {
            if inner.used_nonces.len() >= MAX_USED_TICKET_NONCES {
                inner.used_nonces.clear();
            }
            inner.used_nonces.insert(nonce_hex);
        }

        let (log_event, log_reason) = match violation {
            Some(warn_reason) => ("unplanned_reboot_observed", warn_reason.to_string()),
            None => ("authorized_boot", ticket_reason),
        };
        let log_entry = Self::append_boot_log(
            &mut inner,
            log_event,
            node_id,
            &meas_hex,
            &chip_bytes,
            &boot_pk_hex,
            &log_reason,
            now,
        );

        let entry = inner.nodes.get_mut(node_id).unwrap();
        if entry.pinned_chip_id_hex.is_none() {
            entry.pinned_chip_id_hex = Some(chip_hex);
        }
        entry.active_boot_pubkey_hex = Some(boot_pk_hex);
        entry.last_authorized_boot_unix = Some(now);
        entry.last_heartbeat_unix = Some(now);
        if violation.is_none() {
            entry.quarantined = false;
            entry.quarantine_reason = None;
            entry.quarantined_at_unix = None;
        }
        self.persist(&inner);

        (
            200,
            json!({
                "ok": true,
                "node_id": node_id,
                "action": "unseal",
                "enforcement_mode": self.enforcement_mode.as_str(),
                "warning": violation,
                "boot_log_seq": log_entry.seq,
                "boot_log_entry_hash_hex": log_entry.entry_hash_hex,
                "monarch_x25519_pubkey_hex": HEXLOWER.encode(&eph_kp.public_key_bytes()),
                "nonce_hex": HEXLOWER.encode(&aead_nonce),
                "sealed_unseal_half_hex": HEXLOWER.encode(&ciphertext),
            }),
        )
    }

    /// Continuous liveness heartbeat (`POST /api/v1/boot-gate/heartbeat`):
    /// Verifies the node still holds its exact RAM-only boot key from its last authorized boot.
    pub fn handle_heartbeat(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct HeartbeatReq {
            node_id: String,
            timestamp: u64,
            epoch_beacon: String,
            boot_pubkey_hex: String,
            signature_hex: String,
        }
        let parsed: Result<HeartbeatReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for boot-gate heartbeat" })),
        };
        let now = unix_now_secs();
        if now.abs_diff(req.timestamp) > HEARTBEAT_MAX_SKEW_SECS {
            return (400, json!({ "error": "heartbeat timestamp skew exceeded" }));
        }
        let Ok(reported_pk) = decode_fixed_hex::<32>(&req.boot_pubkey_hex) else {
            return (400, json!({ "error": "invalid boot_pubkey_hex" }));
        };
        let reported_pk_hex = HEXLOWER.encode(&reported_pk);
        let Ok(sig_bytes) = decode_fixed_hex::<64>(&req.signature_hex) else {
            return (400, json!({ "error": "invalid signature_hex" }));
        };

        let node_id = req.node_id.trim();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = inner.nodes.get_mut(node_id) else {
            return (404, json!({ "error": "unknown boot-gate node_id" }));
        };
        if entry.quarantined {
            return (
                403,
                json!({
                    "ok": false,
                    "quarantined": true,
                    "reason": entry.quarantine_reason,
                }),
            );
        }
        if entry.active_boot_pubkey_hex.as_deref() != Some(reported_pk_hex.as_str()) {
            entry.quarantined = true;
            entry.quarantine_reason = Some("unexpected_boot_pubkey_change".to_string());
            entry.quarantined_at_unix = Some(now);
            self.persist(&inner);
            return (
                403,
                json!({
                    "ok": false,
                    "quarantined": true,
                    "reason": "unexpected_boot_pubkey_change",
                }),
            );
        }
        let canonical = Self::canonical_heartbeat_payload(node_id, req.timestamp, &req.epoch_beacon);
        if verify_ed25519_strict_bytes(&reported_pk, canonical.as_bytes(), &sig_bytes).is_err() {
            return (401, json!({ "error": "invalid heartbeat signature" }));
        }
        entry.last_heartbeat_unix = Some(now);
        (200, json!({ "ok": true, "node_id": node_id, "quarantined": false }))
    }

    pub fn is_node_quarantined(&self, node_id: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .nodes
            .get(node_id.trim())
            .map(|n| n.quarantined)
            .unwrap_or(false)
    }

    pub fn quarantine_reason(&self, node_id: &str) -> Option<String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .nodes
            .get(node_id.trim())
            .filter(|n| n.quarantined)
            .and_then(|n| n.quarantine_reason.clone())
    }

    pub fn handle_status(&self) -> (u16, JsonValue) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let nodes: Vec<JsonValue> = inner
            .nodes
            .values()
            .map(|n| {
                json!({
                    "node_id": n.node_id,
                    "pinned_chip_id_hex": n.pinned_chip_id_hex,
                    "active_boot_pubkey_hex": n.active_boot_pubkey_hex,
                    "unseal_half_loaded": n.unseal_half.is_some(),
                    "last_authorized_boot_unix": n.last_authorized_boot_unix,
                    "last_heartbeat_unix": n.last_heartbeat_unix,
                    "quarantined": n.quarantined,
                    "quarantine_reason": n.quarantine_reason,
                    "quarantined_at_unix": n.quarantined_at_unix,
                })
            })
            .collect();
        (
            200,
            json!({
                "ok": true,
                "enforcement_mode": self.enforcement_mode.as_str(),
                "nodes": nodes,
            }),
        )
    }

    /// Returns the append-only, hash-chained Boot Transparency Log (`GET /api/v1/boot-gate/log`).
    pub fn handle_boot_log(&self) -> (u16, JsonValue) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let head_hash_hex = inner
            .boot_log
            .last()
            .map(|e| e.entry_hash_hex.clone())
            .unwrap_or_else(|| "0".repeat(64));
        (
            200,
            json!({
                "ok": true,
                "enforcement_mode": self.enforcement_mode.as_str(),
                "head_seq": inner.next_boot_log_seq,
                "head_hash_hex": head_hash_hex,
                "entries": inner.boot_log,
            }),
        )
    }
}

fn valid_node_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn decode_fixed_hex<const N: usize>(raw: &str) -> Result<[u8; N], &'static str> {
    let bytes = HEXLOWER_PERMISSIVE
        .decode(raw.trim().as_bytes())
        .map_err(|_| "malformed hex")?;
    if bytes.len() != N {
        return Err("unexpected hex length");
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::{frost_dkg_open_share, frost_keygen_dealer, frost_commit, frost_sign_share, frost_aggregate};

    fn sign_ed25519_with_frost_1of1(seed_share: &elektrine_core::FrostKeyShare, msg: &[u8]) -> [u8; 64] {
        let (nonce, com) = frost_commit(seed_share).unwrap();
        let coms = vec![com];
        let sh = frost_sign_share(seed_share, nonce, &coms, msg).unwrap();
        let mut vs = BTreeMap::new();
        vs.insert(1, seed_share.verifying_share_bytes());
        frost_aggregate(&seed_share.group_public_key_bytes(), &vs, &coms, msg, &[sh]).unwrap()
    }

    #[test]
    fn monarch_boot_gate_authorizes_valid_ticket_and_quarantines_unexpected_reboot_or_chip_swap() {
        let op = frost_keygen_dealer(1, 1).unwrap();
        let op_share = &op.key_shares[0];
        let gate = MonarchBootGateState::new(Some(op.group_public_key), None);

        let unseal_half = [0x42u8; 32];
        let chip_a = HEXLOWER.encode(&[0x11u8; 64]);
        let chip_b = HEXLOWER.encode(&[0x22u8; 64]);
        let meas = HEXLOWER.encode(&[0xAAu8; 48]);

        // 1. Register node with Half 2 and pinned CHIP_ID.
        let mut reg_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "unseal_half_hex": HEXLOWER.encode(&unseal_half),
            "pinned_chip_id_hex": chip_a,
            "expected_measurement_hex": meas,
        }))
        .unwrap();
        assert_eq!(gate.handle_register(&mut reg_body, true).0, 200);

        // 2. Authorized boot with fresh operator-signed ticket succeeds and delivers sealed Half 2.
        let enclave_x25519 = FrostDkgTransportKeypair::generate().unwrap();
        let boot_key_ceremony = frost_keygen_dealer(1, 1).unwrap();
        let boot_pk_hex = HEXLOWER.encode(&boot_key_ceremony.group_public_key);
        let nonce_hex = HEXLOWER.encode(&[0x77u8; 16]);
        let expires_at = unix_now_secs() + 300;
        let ticket_msg = MonarchBootGateState::canonical_boot_ticket_payload(
            "nl-edge-01",
            &meas,
            &chip_a,
            &nonce_hex,
            expires_at,
        );
        let ticket_sig = sign_ed25519_with_frost_1of1(op_share, ticket_msg.as_bytes());

        let mut unseal_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_a,
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x25519.public_key_bytes()),
            "ticket": {
                "nonce_hex": nonce_hex,
                "expires_at": expires_at,
                "signature_hex": HEXLOWER.encode(&ticket_sig),
            }
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut unseal_body);
        assert_eq!(st, 200);
        assert_eq!(resp["action"], "unseal");

        let monarch_x = decode_fixed_hex::<32>(resp["monarch_x25519_pubkey_hex"].as_str().unwrap()).unwrap();
        let aead_n = decode_fixed_hex::<24>(resp["nonce_hex"].as_str().unwrap()).unwrap();
        let ct = decode_fixed_hex::<48>(resp["sealed_unseal_half_hex"].as_str().unwrap()).unwrap();
        let opened = frost_dkg_open_share(
            &enclave_x25519,
            &monarch_x,
            "boot_gate:nl-edge-01",
            0,
            1,
            &aead_n,
            &ct,
        )
        .unwrap();
        assert_eq!(*opened, unseal_half);

        // 3. Replaying the exact same ticket fails closed and quarantines!
        let mut replay_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_a,
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x25519.public_key_bytes()),
            "ticket": {
                "nonce_hex": nonce_hex,
                "expires_at": expires_at,
                "signature_hex": HEXLOWER.encode(&ticket_sig),
            }
        }))
        .unwrap();
        let (rst, rresp) = gate.handle_unseal(&mut replay_body);
        assert_eq!(rst, 403);
        assert_eq!(rresp["quarantined"], true);
        assert_eq!(rresp["action"], "halt");

        // 4. Unexpected reboot without a boot ticket (physical DDR5 interposer install!) quarantines & halts.
        let mut bare_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_a,
            "boot_pubkey_hex": HEXLOWER.encode(&[0x99u8; 32]),
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x25519.public_key_bytes()),
        }))
        .unwrap();
        let (bst, bresp) = gate.handle_unseal(&mut bare_body);
        assert_eq!(bst, 403);
        assert_eq!(bresp["reason"], "unexpected_reboot_without_boot_ticket");

        // 5. CHIP_ID swap (migrated to pre-tapped blade) quarantines immediately.
        let mut chip_body = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_b,
            "boot_pubkey_hex": boot_pk_hex,
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x25519.public_key_bytes()),
        }))
        .unwrap();
        let (cst, cresp) = gate.handle_unseal(&mut chip_body);
        assert_eq!(cst, 403);
        assert_eq!(cresp["reason"], "chip_id_mismatch");

        // 6. Boot Transparency Log recorded all 4 events in an intact SHA-256 hash chain!
        let (lst, lresp) = gate.handle_boot_log();
        assert_eq!(lst, 200);
        let entries = lresp["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["event"], "authorized_boot");
        assert_eq!(entries[1]["event"], "quarantined");
        assert_eq!(entries[2]["event"], "quarantined");
        assert_eq!(entries[3]["event"], "quarantined");
        let mut expected_prev = "0".repeat(64);
        for e in entries {
            assert_eq!(e["prev_hash_hex"].as_str().unwrap(), expected_prev);
            let recomputed = MonarchBootGateState::compute_boot_log_entry_hash(
                e["seq"].as_u64().unwrap(),
                e["prev_hash_hex"].as_str().unwrap(),
                e["event"].as_str().unwrap(),
                e["node_id"].as_str().unwrap(),
                e["measurement_hex"].as_str().unwrap(),
                e["chip_id_sha256_hex"].as_str().unwrap(),
                e["boot_pubkey_hex"].as_str().unwrap(),
                e["reason"].as_str().unwrap(),
                e["timestamp_unix"].as_u64().unwrap(),
            );
            assert_eq!(e["entry_hash_hex"].as_str().unwrap(), recomputed);
            expected_prev = recomputed;
        }
    }

    #[test]
    fn monarch_boot_gate_observe_mode_never_locks_out_accidental_reboot() {
        let op = frost_keygen_dealer(1, 1).unwrap();
        let gate = MonarchBootGateState::new_with_mode(
            Some(op.group_public_key),
            None,
            BootGateEnforcementMode::Observe,
        );
        let unseal_half = [0x99u8; 32];
        let chip_a = HEXLOWER.encode(&[0x33u8; 64]);
        let meas = HEXLOWER.encode(&[0xBBu8; 48]);

        let mut reg = serde_json::to_vec(&json!({
            "node_id": "ca-edge-01",
            "unseal_half_hex": HEXLOWER.encode(&unseal_half),
            "pinned_chip_id_hex": chip_a,
        }))
        .unwrap();
        assert_eq!(gate.handle_register(&mut reg, true).0, 200);

        // Ticketless accidental reboot in Observe mode STILL returns 200 + Half 2, does NOT quarantine,
        // and records an `unplanned_reboot_observed` entry in the Boot Transparency Log.
        let enclave_x = FrostDkgTransportKeypair::generate().unwrap();
        let mut bare = serde_json::to_vec(&json!({
            "node_id": "ca-edge-01",
            "measurement_hex": meas,
            "chip_id_hex": chip_a,
            "boot_pubkey_hex": HEXLOWER.encode(&[0x77u8; 32]),
            "x25519_pubkey_hex": HEXLOWER.encode(&enclave_x.public_key_bytes()),
        }))
        .unwrap();
        let (st, resp) = gate.handle_unseal(&mut bare);
        assert_eq!(st, 200);
        assert_eq!(resp["action"], "unseal");
        assert_eq!(resp["enforcement_mode"], "observe");
        assert_eq!(resp["warning"], "unexpected_reboot_without_boot_ticket");
        assert!(!gate.is_node_quarantined("ca-edge-01"));

        let (_, log_json) = gate.handle_boot_log();
        let entries = log_json["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["event"], "unplanned_reboot_observed");
    }
}
