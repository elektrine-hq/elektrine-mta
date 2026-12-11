//! Offline Attested RLN (`elektrine-attested-rln-v2`) edge verifier with
//! bounded in-RAM per-epoch nullifier tracking and automatic Shamir secret
//! extraction / global commitment slashing.
//!
//! Accepts `Authorization: AttestedRLN token="<base64url-json>"` where the
//! decoded JSON payload carries:
//! ```json
//! {
//!   "proof": { ... },
//!   "root_bundle": { ... },
//!   "epoch": "2026-12-07T23",
//!   "slot": 0,
//!   "message": "..."
//! }
//! ```
//! Verifies completely offline inside SEV-SNP edge RAM with zero calls to
//! origin: checks Ed25519 root-bundle witness signatures, verifies the
//! \>= 128-bit `F_{p^2}` Goldilocks Poseidon2-GL12 DEEP-ALI FRI STARK proof
//! (40 queries × 3 bits + 12-bit PoW = 132-bit query soundness), binds
//! `(host, epoch, slot)` and `message`, and automatically recovers the
//! spammer's 256-bit secret `s` on any same-epoch double-spend.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

use data_encoding::BASE64URL_NOPAD;
use elektrine_core::attested_rln::{
    AttestedRlnProof, Fe4, RlnRootBundle, commit_identity, derive_scope, fe4_to_bytes, fe4_to_hex,
    hash_message, recover_secret_from_shares, verify_rln, verify_root_bundle,
};
use serde::{Deserialize, Serialize};

const MAX_SEEN_NULLIFIERS: usize = 65_536;
const MAX_SLASHED_COMMITMENTS: usize = 16_384;
const MAX_TOKEN_B64_LEN: usize = 192 * 1024;
const DEFAULT_MAX_SLOTS: u32 = 16;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RlnTrustedKeyEntry {
    pub key_id: String,
    pub pubkey_b64url: String,
}

#[derive(Debug, Clone, Default)]
pub struct AttestedRlnKeySet {
    keys: Vec<(String, [u8; 32])>,
    min_signatures: usize,
}

impl AttestedRlnKeySet {
    pub fn from_entries(entries: &[RlnTrustedKeyEntry], min_signatures: usize) -> Self {
        let mut keys = Vec::new();
        for entry in entries {
            let trimmed = entry.pubkey_b64url.trim().trim_end_matches('=');
            let Ok(raw) = BASE64URL_NOPAD.decode(trimmed.as_bytes()) else {
                continue;
            };
            let Ok(arr): Result<[u8; 32], _> = raw.try_into() else {
                continue;
            };
            if !entry.key_id.trim().is_empty() {
                keys.push((entry.key_id.trim().to_string(), arr));
            }
        }
        Self {
            keys,
            min_signatures: min_signatures.max(1),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn min_signatures(&self) -> usize {
        self.min_signatures
    }

    pub fn as_refs(&self) -> Vec<(&str, [u8; 32])> {
        self.keys
            .iter()
            .map(|(k, pk)| (k.as_str(), *pk))
            .collect()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AttestedRlnEnvelope {
    pub proof: AttestedRlnProof,
    pub root_bundle: RlnRootBundle,
    pub epoch: String,
    #[serde(default)]
    pub slot: u32,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeRlnOutcome {
    Allowed {
        nullifier_hex: String,
        tier: String,
    },
    Slashed {
        nullifier_hex: String,
        recovered_secret_hex: String,
        slashed_commitment_hex: String,
    },
    Rejected(&'static str),
}

#[derive(Debug, Clone)]
struct SeenNullifier {
    scope_x: Fe4,
    msg_m: Fe4,
    share_y: Fe4,
}

#[derive(Debug, Default)]
struct RlnState {
    seen: HashMap<[u8; 32], SeenNullifier>,
    seen_order: VecDeque<[u8; 32]>,
    slashed_commitments: HashSet<[u8; 32]>,
    slashed_order: VecDeque<[u8; 32]>,
}

impl RlnState {
    fn record_seen(&mut self, nullifier: [u8; 32], entry: SeenNullifier) {
        if !self.seen.contains_key(&nullifier) {
            if self.seen_order.len() >= MAX_SEEN_NULLIFIERS
                && let Some(oldest) = self.seen_order.pop_front()
            {
                self.seen.remove(&oldest);
            }
            self.seen_order.push_back(nullifier);
        }
        self.seen.insert(nullifier, entry);
    }

    fn record_slash(&mut self, commitment: [u8; 32]) {
        if self.slashed_commitments.insert(commitment) {
            if self.slashed_order.len() >= MAX_SLASHED_COMMITMENTS
                && let Some(oldest) = self.slashed_order.pop_front()
            {
                self.slashed_commitments.remove(&oldest);
            }
            self.slashed_order.push_back(commitment);
        }
    }
}

#[derive(Debug, Default)]
pub struct AttestedRlnVerifier {
    state: Mutex<RlnState>,
}

impl AttestedRlnVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn slashed_count(&self) -> usize {
        self.state
            .lock()
            .map(|s| s.slashed_commitments.len())
            .unwrap_or(0)
    }

    pub fn is_commitment_slashed(&self, commitment: &Fe4) -> bool {
        let key = fe4_to_bytes(commitment);
        self.state
            .lock()
            .map(|s| s.slashed_commitments.contains(&key))
            .unwrap_or(false)
    }

    /// Parses and verifies `Authorization: AttestedRLN token="<base64url>"`
    /// completely offline.
    pub fn verify_authorization_header(
        &self,
        header_value: &str,
        expected_domain: &str,
        key_set: &AttestedRlnKeySet,
        now_unix: u64,
    ) -> EdgeRlnOutcome {
        let Some(token_b64) = extract_attested_rln_token(header_value) else {
            return EdgeRlnOutcome::Rejected("missing_attested_rln_scheme");
        };
        if token_b64.len() > MAX_TOKEN_B64_LEN {
            return EdgeRlnOutcome::Rejected("token_too_large");
        }
        let Ok(raw_json) = BASE64URL_NOPAD.decode(token_b64.trim_end_matches('=').as_bytes())
        else {
            return EdgeRlnOutcome::Rejected("invalid_base64url");
        };
        let Ok(env) = serde_json::from_slice::<AttestedRlnEnvelope>(&raw_json) else {
            return EdgeRlnOutcome::Rejected("invalid_envelope_json");
        };
        self.verify_envelope(&env, expected_domain, DEFAULT_MAX_SLOTS, key_set, now_unix)
    }

    pub fn verify_envelope(
        &self,
        env: &AttestedRlnEnvelope,
        expected_domain: &str,
        max_slots: u32,
        key_set: &AttestedRlnKeySet,
        now_unix: u64,
    ) -> EdgeRlnOutcome {
        if key_set.is_empty() {
            return EdgeRlnOutcome::Rejected("no_trusted_rln_keys");
        }
        if env.slot >= max_slots {
            return EdgeRlnOutcome::Rejected("slot_exceeds_rate_limit");
        }
        if !is_fresh_hourly_epoch(&env.epoch, now_unix) {
            return EdgeRlnOutcome::Rejected("stale_or_invalid_epoch");
        }
        if env.message.trim().is_empty() {
            return EdgeRlnOutcome::Rejected("missing_message");
        }

        // 1. Check scope binding to (expected_domain, epoch, slot)
        let expected_scope = derive_scope(expected_domain, &env.epoch, env.slot);
        if env.proof.public_inputs.scope_x != expected_scope {
            return EdgeRlnOutcome::Rejected("scope_mismatch");
        }

        // 2. Always enforce message hash binding so attackers cannot reuse a
        //    proof without binding the signed message.
        let expected_msg = hash_message(env.message.as_bytes());
        if env.proof.public_inputs.msg_m != expected_msg {
            return EdgeRlnOutcome::Rejected("message_mismatch");
        }

        // 3. Verify witness/issuer Ed25519 signatures on the attached root bundle
        let trusted_refs = key_set.as_refs();
        if verify_root_bundle(
            &env.root_bundle,
            &env.proof.public_inputs.merkle_root,
            &trusted_refs,
            key_set.min_signatures(),
            now_unix,
        )
        .is_err()
        {
            return EdgeRlnOutcome::Rejected("invalid_root_bundle");
        }

        // 4. Verify the Goldilocks Poseidon2-GL12 ZK DEEP-ALI FRI STARK offline
        if verify_rln(&env.proof).is_err() {
            return EdgeRlnOutcome::Rejected("invalid_stark_proof");
        }

        let nullifier_fe = env.proof.public_inputs.nullifier;
        let nullifier_bytes = fe4_to_bytes(&nullifier_fe);
        let nullifier_hex = fe4_to_hex(&nullifier_fe);
        let msg_m = env.proof.public_inputs.msg_m;
        let share_y = env.proof.public_inputs.share_y;

        let Ok(mut guard) = self.state.lock() else {
            return EdgeRlnOutcome::Rejected("state_lock_poisoned");
        };

        if let Some(prev) = guard.seen.get(&nullifier_bytes).cloned() {
            if prev.msg_m == msg_m && prev.share_y == share_y {
                return EdgeRlnOutcome::Rejected("duplicate_replay");
            }
            if let Ok(secret) = recover_secret_from_shares(
                &prev.scope_x,
                &nullifier_fe,
                &prev.msg_m,
                &prev.share_y,
                &msg_m,
                &share_y,
            ) {
                let commitment = commit_identity(&secret);
                guard.record_slash(fe4_to_bytes(&commitment));
                return EdgeRlnOutcome::Slashed {
                    nullifier_hex,
                    recovered_secret_hex: fe4_to_hex(&secret),
                    slashed_commitment_hex: fe4_to_hex(&commitment),
                };
            }
            return EdgeRlnOutcome::Rejected("rate_limit_exceeded");
        }

        guard.record_seen(
            nullifier_bytes,
            SeenNullifier {
                scope_x: expected_scope,
                msg_m,
                share_y,
            },
        );

        EdgeRlnOutcome::Allowed {
            nullifier_hex,
            tier: env.root_bundle.tier.clone(),
        }
    }
}

pub fn is_fresh_hourly_epoch(epoch: &str, now_unix: u64) -> bool {
    let Some(epoch_unix) = parse_hourly_epoch_unix(epoch) else {
        return false;
    };
    let current_hour_unix = (now_unix / 3600) * 3600;
    epoch_unix.abs_diff(current_hour_unix) <= 3600
}

fn parse_hourly_epoch_unix(epoch: &str) -> Option<u64> {
    let b = epoch.as_bytes();
    if b.len() != 13 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let year: i64 = std::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let month: u32 = std::str::from_utf8(&b[5..7]).ok()?.parse().ok()?;
    let day: u32 = std::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    let hour: u64 = std::str::from_utf8(&b[11..13]).ok()?.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || hour > 23 {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    // Howard Hinnant civil-from-days inverse (UTC days since 1970-01-01).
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
    Some((days as u64) * 86_400 + hour * 3600)
}

pub fn extract_attested_rln_token(header_value: &str) -> Option<&str> {
    for part in header_value.split(',') {
        let trimmed = part.trim();
        let rest = trimmed
            .strip_prefix("AttestedRLN ")
            .or_else(|| trimmed.strip_prefix("attestedrln "))?;
        for param in rest.split([',', ';', ' ']) {
            let p = param.trim();
            if let Some(val) = p.strip_prefix("token=") {
                let unquoted = val.trim_matches('"');
                if !unquoted.is_empty() {
                    return Some(unquoted);
                }
            }
        }
    }
    None
}

pub fn build_www_authenticate_rln_header(domain: &str, epoch: &str, limit: u32) -> String {
    format!(
        "AttestedRLN domain=\"{domain}\", epoch=\"{epoch}\", limit=\"{limit}\", directory=\"https://elektrine.com/api/atomine/rln/directory\""
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use elektrine_core::attested_rln::{
        RLN_PROTOCOL_VERSION, RlnRootSignature, RlnWitness, bytes_to_fe4,
        canonical_root_bundle_payload, merkle_root_and_path, prove_rln,
    };

    fn signed_bundle(
        sk: &SigningKey,
        key_id: &str,
        root: &Fe4,
        now: u64,
    ) -> (RlnRootBundle, AttestedRlnKeySet) {
        let mut bundle = RlnRootBundle {
            version: RLN_PROTOCOL_VERSION.to_string(),
            tier: "vdf".to_string(),
            tree_id: "tree-1".to_string(),
            epoch: "2026-12-07T23".to_string(),
            leaf_count: 2,
            merkle_root_hex: fe4_to_hex(root),
            issued_at: now.saturating_sub(10),
            expires_at: now + 3600,
            signatures: Vec::new(),
        };
        let payload = canonical_root_bundle_payload(&bundle);
        let sig = sk.sign(payload.as_bytes());
        bundle.signatures.push(RlnRootSignature {
            key_id: key_id.to_string(),
            signer: "monarch-ca-sev-snp".to_string(),
            signature_b64url: BASE64URL_NOPAD.encode(&sig.to_bytes()),
        });
        let key_set = AttestedRlnKeySet::from_entries(
            &[RlnTrustedKeyEntry {
                key_id: key_id.to_string(),
                pubkey_b64url: BASE64URL_NOPAD.encode(&sk.verifying_key().to_bytes()),
            }],
            1,
        );
        (bundle, key_set)
    }

    #[test]
    fn edge_verifier_allows_honest_request_and_slashes_spammer_offline() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let secret = bytes_to_fe4(b"edge-test-secret\0", b"alice");
        let commitment = commit_identity(&secret);
        let other = commit_identity(&bytes_to_fe4(b"edge-test-secret\0", b"bob"));
        let (root, siblings, bits) = merkle_root_and_path(&[other, commitment], 1).unwrap();
        // 2026-12-07T23:00:00Z
        let now = 1_796_684_400u64;
        let (bundle, key_set) = signed_bundle(&sk, "monarch-v1", &root, now);

        let scope = derive_scope("acme.com", "2026-12-07T23", 0);
        let m1 = hash_message(b"GET /article/1");
        let p1 = prove_rln(
            &RlnWitness {
                secret,
                merkle_siblings: siblings.clone(),
                merkle_path_bits: bits.clone(),
            },
            &root,
            &scope,
            &m1,
        )
        .unwrap();

        let env1 = AttestedRlnEnvelope {
            proof: p1,
            root_bundle: bundle.clone(),
            epoch: "2026-12-07T23".to_string(),
            slot: 0,
            message: "GET /article/1".to_string(),
        };
        let token_b64 = BASE64URL_NOPAD.encode(serde_json::to_vec(&env1).unwrap().as_slice());
        assert!(
            token_b64.len() <= MAX_TOKEN_B64_LEN,
            "v2 AttestedRLN token {} exceeded MAX_TOKEN_B64_LEN ({})",
            token_b64.len(),
            MAX_TOKEN_B64_LEN
        );
        let hdr1 = format!("AttestedRLN token=\"{token_b64}\"");

        let verifier = AttestedRlnVerifier::new();
        match verifier.verify_authorization_header(&hdr1, "acme.com", &key_set, now) {
            EdgeRlnOutcome::Allowed { tier, .. } => assert_eq!(tier, "vdf"),
            other => panic!("expected Allowed, got {other:?}"),
        }

        // Second distinct request under same slot -> automatic secret extraction & slash!
        let m2 = hash_message(b"GET /article/2");
        let p2 = prove_rln(
            &RlnWitness {
                secret,
                merkle_siblings: siblings,
                merkle_path_bits: bits,
            },
            &root,
            &scope,
            &m2,
        )
        .unwrap();
        let env2 = AttestedRlnEnvelope {
            proof: p2,
            root_bundle: bundle,
            epoch: "2026-12-07T23".to_string(),
            slot: 0,
            message: "GET /article/2".to_string(),
        };
        let hdr2 = format!(
            "AttestedRLN token=\"{}\"",
            BASE64URL_NOPAD.encode(serde_json::to_vec(&env2).unwrap().as_slice())
        );

        match verifier.verify_authorization_header(&hdr2, "acme.com", &key_set, now) {
            EdgeRlnOutcome::Slashed {
                recovered_secret_hex,
                slashed_commitment_hex,
                ..
            } => {
                assert_eq!(recovered_secret_hex, fe4_to_hex(&secret));
                assert_eq!(slashed_commitment_hex, fe4_to_hex(&commitment));
                assert!(verifier.is_commitment_slashed(&commitment));
            }
            other => panic!("expected Slashed, got {other:?}"),
        }

        // Arbitrary or stale epochs MUST be rejected (prevents infinite rate-limit bypass).
        let stale_env = AttestedRlnEnvelope {
            epoch: "arbitrary-epoch-999".to_string(),
            ..env1.clone()
        };
        assert_eq!(
            verifier.verify_envelope(&stale_env, "acme.com", DEFAULT_MAX_SLOTS, &key_set, now),
            EdgeRlnOutcome::Rejected("stale_or_invalid_epoch")
        );

        // Empty message MUST be rejected.
        let empty_msg_env = AttestedRlnEnvelope {
            message: String::new(),
            ..env1
        };
        assert_eq!(
            verifier.verify_envelope(&empty_msg_env, "acme.com", DEFAULT_MAX_SLOTS, &key_set, now),
            EdgeRlnOutcome::Rejected("missing_message")
        );
    }
}
