//! RAM-only Monarch 2-of-N Additive-Pair Threshold RSA-2048 DKIM signer (`a=rsa-sha256`).
//!
//! Each Monarch node holds ONLY its additive pair exponent halves (`d_{ij, self}`)
//! for unordered pairs `{i, j}`, never the full private exponent `d` or primes `(p, q)`.
//! Outbound MTAs request 2 partial signatures over WireGuard (`/api/v1/rsa-dkim/sign-partial`)
//! and combine `s = (s_a * s_b) mod N` locally, verifying `s^e mod N == EM(sha256_digest)`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    THRESHOLD_RSA_EXPONENT_E, THRESHOLD_RSA_MODULUS_BYTES, ThresholdRsaNodeShare,
    threshold_rsa2048_keygen_dealer, zeroize_with_fence,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::frost::valid_frost_key_id;
use crate::oracle::{BlindTokenBucket, DEFAULT_BLIND_ORACLE_BURST, DEFAULT_BLIND_ORACLE_RPS};

pub const MAX_RSA_DKIM_KEYS: usize = 32;

#[derive(Serialize, Deserialize)]
struct SerializedRsaDkimToken {
    v: u8,
    key_id: String,
    node_id: u16,
    max_signers: u16,
    modulus_b64: String,
    spki_der_b64: String,
    pair_shares_b64: BTreeMap<u16, String>,
}

pub struct ParsedRsaDkimToken {
    pub key_id: String,
    pub share: ThresholdRsaNodeShare,
}

/// Formats a node share token as `mr1:<base64_json>` for sealed RAM unsealing.
pub fn format_rsa_dkim_share_token(
    key_id: &str,
    share: &ThresholdRsaNodeShare,
) -> Result<Zeroizing<String>, String> {
    let mut pairs = BTreeMap::new();
    for peer_id in share.pair_ids() {
        if let Some(bytes) = share.pair_share_bytes(peer_id) {
            pairs.insert(peer_id, BASE64.encode(bytes));
        }
    }
    let wire = SerializedRsaDkimToken {
        v: 1,
        key_id: key_id.to_string(),
        node_id: share.node_id,
        max_signers: share.max_signers,
        modulus_b64: BASE64.encode(&share.modulus_be),
        spki_der_b64: BASE64.encode(&share.spki_der),
        pair_shares_b64: pairs,
    };
    let mut raw_json = Zeroizing::new(
        serde_json::to_vec(&wire).map_err(|e| format!("failed encoding rsa-dkim token: {e}"))?,
    );
    let encoded = Zeroizing::new(format!("mr1:{}", BASE64.encode(&*raw_json)));
    zeroize_with_fence(&mut *raw_json);
    Ok(encoded)
}

pub fn parse_rsa_dkim_share_token(token: &str) -> Result<ParsedRsaDkimToken, String> {
    let trimmed = token.trim();
    let Some(b64) = trimmed.strip_prefix("mr1:") else {
        return Err("invalid RSA-DKIM token prefix (expected mr1:<base64>)".to_string());
    };
    let mut raw = Zeroizing::new(
        BASE64
            .decode(b64.as_bytes())
            .map_err(|_| "malformed base64 in RSA-DKIM token".to_string())?,
    );
    let parsed: SerializedRsaDkimToken = serde_json::from_slice(&raw)
        .map_err(|_| "malformed JSON in RSA-DKIM token".to_string())?;
    zeroize_with_fence(&mut *raw);
    if parsed.v != 1 || !valid_frost_key_id(&parsed.key_id) {
        return Err("invalid version or key_id in RSA-DKIM token".to_string());
    }
    let modulus_be = BASE64
        .decode(parsed.modulus_b64.as_bytes())
        .map_err(|_| "malformed modulus_b64".to_string())?;
    let spki_der = BASE64
        .decode(parsed.spki_der_b64.as_bytes())
        .map_err(|_| "malformed spki_der_b64".to_string())?;
    let mut pair_shares = BTreeMap::new();
    for (peer_id, share_b64) in &parsed.pair_shares_b64 {
        let bytes = Zeroizing::new(
            BASE64
                .decode(share_b64.as_bytes())
                .map_err(|_| "malformed pair share base64".to_string())?,
        );
        if bytes.len() != THRESHOLD_RSA_MODULUS_BYTES {
            return Err("RSA-DKIM pair share must be 256 bytes".to_string());
        }
        pair_shares.insert(*peer_id, bytes);
    }
    let share = ThresholdRsaNodeShare::from_parts(
        parsed.node_id,
        parsed.max_signers,
        modulus_be,
        THRESHOLD_RSA_EXPONENT_E,
        spki_der,
        pair_shares,
    )
    .map_err(|e| e.to_string())?;
    Ok(ParsedRsaDkimToken {
        key_id: parsed.key_id,
        share,
    })
}

pub struct MonarchRsaDkimCeremonyOutput {
    pub key_id: String,
    pub dkim_dns_txt: String,
    pub spki_sha256_hex: String,
    pub modulus_b64: String,
    pub tokens: Vec<(u16, Zeroizing<String>)>,
}

pub fn generate_rsa_dkim_ceremony(
    key_id: &str,
    max_signers: u16,
) -> Result<MonarchRsaDkimCeremonyOutput, String> {
    if !valid_frost_key_id(key_id) {
        return Err("invalid RSA-DKIM key_id".to_string());
    }
    let ceremony = threshold_rsa2048_keygen_dealer(max_signers).map_err(|e| e.to_string())?;
    let spki_sha256_hex = HEXLOWER.encode(&Sha256::digest(&ceremony.spki_der));
    let mut tokens = Vec::with_capacity(ceremony.node_shares.len());
    for share in &ceremony.node_shares {
        tokens.push((share.node_id, format_rsa_dkim_share_token(key_id, share)?));
    }
    Ok(MonarchRsaDkimCeremonyOutput {
        key_id: key_id.to_string(),
        dkim_dns_txt: ceremony.dkim_dns_txt,
        spki_sha256_hex,
        modulus_b64: BASE64.encode(&ceremony.modulus_be),
        tokens,
    })
}

pub struct MonarchRsaDkimState {
    keys: RwLock<HashMap<String, Arc<ThresholdRsaNodeShare>>>,
    rate_limiter: BlindTokenBucket,
}

impl Default for MonarchRsaDkimState {
    fn default() -> Self {
        Self::new(DEFAULT_BLIND_ORACLE_RPS, DEFAULT_BLIND_ORACLE_BURST)
    }
}

impl MonarchRsaDkimState {
    pub fn new(rps: f64, burst: f64) -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
            rate_limiter: BlindTokenBucket::new(rps, burst),
        }
    }

    pub fn unseal_token(&self, token: &str) -> Result<(String, u16, u16, String), String> {
        let parsed = parse_rsa_dkim_share_token(token)?;
        let node_id = parsed.share.node_id;
        let max_signers = parsed.share.max_signers;
        let spki_sha256 = HEXLOWER.encode(&Sha256::digest(&parsed.share.spki_der));
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        if !keys.contains_key(&parsed.key_id) && keys.len() >= MAX_RSA_DKIM_KEYS {
            return Err("maximum RSA-DKIM key slots reached".to_string());
        }
        keys.insert(parsed.key_id.clone(), Arc::new(parsed.share));
        Ok((parsed.key_id, node_id, max_signers, spki_sha256))
    }

    pub fn loaded_key_summaries(&self) -> Vec<JsonValue> {
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<(String, JsonValue)> = keys
            .iter()
            .map(|(kid, k)| {
                (
                    kid.clone(),
                    json!({
                        "key_id": kid,
                        "node_id": k.node_id,
                        "max_signers": k.max_signers,
                        "modulus_b64": BASE64.encode(&k.modulus_be),
                        "dkim_dns_txt": k.dkim_dns_txt_value(),
                        "spki_sha256_hex": HEXLOWER.encode(&Sha256::digest(&k.spki_der)),
                    }),
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.into_iter().map(|(_, v)| v).collect()
    }

    pub fn handle_list_keys(&self) -> (u16, JsonValue) {
        (200, json!({ "ok": true, "keys": self.loaded_key_summaries() }))
    }

    pub fn handle_unseal(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            token: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (403, json!({ "error": "rsa-dkim unseal requires admin control peer" }));
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid rsa-dkim unseal JSON body" })),
        };
        match self.unseal_token(&req.token) {
            Ok((key_id, node_id, max_signers, spki_sha256)) => (
                200,
                json!({
                    "ok": true,
                    "key_id": key_id,
                    "node_id": node_id,
                    "max_signers": max_signers,
                    "spki_sha256_hex": spki_sha256,
                }),
            ),
            Err(e) => (400, json!({ "error": e })),
        }
    }

    /// Immediately wipes all loaded RSA-DKIM shares from RAM.
    pub fn seal_all(&self) {
        self.keys.write().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn handle_seal(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            #[serde(default)]
            key_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (403, json!({ "error": "rsa-dkim seal requires admin control peer" }));
        }
        let req = parsed.unwrap_or(Req { key_id: None });
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let sealed_count = match req.key_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(kid) => usize::from(keys.remove(kid).is_some()),
            None => {
                let n = keys.len();
                keys.clear();
                n
            }
        };
        (200, json!({ "ok": true, "sealed_count": sealed_count }))
    }

    pub fn handle_sign_partial(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            peer_node_id: u16,
            sha256_digest_hex: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid rsa-dkim sign-partial JSON body" })),
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "monarch rsa-dkim rate limit exceeded" }));
        }
        let key_id = req.key_id.trim();
        let digest_vec = match HEXLOWER_PERMISSIVE.decode(req.sha256_digest_hex.trim().as_bytes()) {
            Ok(v) if v.len() == 32 => v,
            _ => return (400, json!({ "error": "sha256_digest_hex must be 32 bytes (64 hex chars)" })),
        };
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&digest_vec);

        let share = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(key_id).cloned()
        };
        let Some(share) = share else {
            return (404, json!({ "error": "unknown or sealed rsa-dkim key_id" }));
        };
        match share.partial_sign_sha256(req.peer_node_id, &digest) {
            Ok(partial) => (
                200,
                json!({
                    "ok": true,
                    "key_id": key_id,
                    "node_id": share.node_id,
                    "partial_sig_b64": BASE64.encode(&partial),
                    "modulus_b64": BASE64.encode(&share.modulus_be),
                }),
            ),
            Err(e) => (400, json!({ "error": e.to_string() })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::threshold_rsa_combine_and_verify;

    #[test]
    fn monarch_rsa_dkim_unseal_and_2of3_partial_signing_roundtrips() {
        let ceremony = generate_rsa_dkim_ceremony("dkim_rsa_elektrine_com", 3).unwrap();
        let state_1 = MonarchRsaDkimState::default();
        let state_2 = MonarchRsaDkimState::default();
        let state_3 = MonarchRsaDkimState::default();

        for (state, (_, tok)) in [(&state_1, &ceremony.tokens[0]), (&state_2, &ceremony.tokens[1]), (&state_3, &ceremony.tokens[2])] {
            let mut body = serde_json::to_vec(&json!({ "token": &**tok })).unwrap();
            let (st, resp) = state.handle_unseal(&mut body, true);
            assert_eq!(st, 200, "{resp}");
        }

        let digest: [u8; 32] = Sha256::digest(b"dkim-headers-canonical").into();
        let mut b1 = serde_json::to_vec(&json!({
            "key_id": "dkim_rsa_elektrine_com",
            "peer_node_id": 3,
            "sha256_digest_hex": HEXLOWER.encode(&digest),
        }))
        .unwrap();
        let (st1, r1) = state_1.handle_sign_partial(&mut b1);
        assert_eq!(st1, 200, "{r1}");

        let mut b3 = serde_json::to_vec(&json!({
            "key_id": "dkim_rsa_elektrine_com",
            "peer_node_id": 1,
            "sha256_digest_hex": HEXLOWER.encode(&digest),
        }))
        .unwrap();
        let (st3, r3) = state_3.handle_sign_partial(&mut b3);
        assert_eq!(st3, 200, "{r3}");

        let mod_be = BASE64.decode(ceremony.modulus_b64.as_bytes()).unwrap();
        let pa = BASE64.decode(r1["partial_sig_b64"].as_str().unwrap().as_bytes()).unwrap();
        let pb = BASE64.decode(r3["partial_sig_b64"].as_str().unwrap().as_bytes()).unwrap();
        let sig = threshold_rsa_combine_and_verify(&mod_be, THRESHOLD_RSA_EXPONENT_E, &digest, &pa, &pb).unwrap();
        assert_eq!(sig.len(), 256);
    }
}
