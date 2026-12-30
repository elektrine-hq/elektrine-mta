//! Pure-Rust RFC 9591 Monarch FROST(Ed25519, SHA-512) quorum HTTP client.
//!
//! Shared by:
//! - `mta-outbound` for threshold RFC 8463 Ed25519 DKIM signing (`a=ed25519-sha256`)
//! - `monarch frost-sign <key_id> <file>` CLI for threshold release/manifest signing
//!   (so offline signing keys never have to sit as PEM files on a laptop disk).
//!
//! Security invariants:
//! - Every outbound request is authenticated with `X-API-Key` + HMAC-SHA256
//!   (`X-Elektrine-Timestamp`, `X-Elektrine-Nonce`, `X-Elektrine-Signature`).
//! - Every returned Round-2 partial signature share is verified against the
//!   caller's pinned `verifying_shares` map and strictly verified with
//!   `ed25519_dalek::VerifyingKey::verify_strict` before returning.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    FROST_ELEMENT_LEN, FROST_SIGNATURE_LEN, FrostSignatureShare, FrostSigningCommitment,
    frost_aggregate,
};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::http::compute_http_hmac_sha256_hex;

const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone)]
pub struct FrostQuorumConfig {
    pub key_id: String,
    pub threshold: u16,
    pub urls: Vec<String>,
    pub api_key: Zeroizing<String>,
    pub group_public_key: [u8; FROST_ELEMENT_LEN],
    pub verifying_shares: BTreeMap<u16, [u8; FROST_ELEMENT_LEN]>,
}

impl std::fmt::Debug for FrostQuorumConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrostQuorumConfig")
            .field("key_id", &self.key_id)
            .field("threshold", &self.threshold)
            .field("urls", &self.urls)
            .field("api_key", &"[REDACTED]")
            .field(
                "group_public_key_hex",
                &HEXLOWER.encode(&self.group_public_key),
            )
            .finish()
    }
}

impl FrostQuorumConfig {
    /// Loads a FROST quorum config for `key_id` from standard Monarch environment variables:
    /// - `MONARCH_FROST_URLS` (fallback `MONARCH_ORACLE_URLS`)
    /// - `MONARCH_ORACLE_API_KEY` (fallback `MTA_HTTP_API_KEY`, `MTA_API_KEY`)
    /// - `MONARCH_FROST_<KEY_ID>_GROUP_PUBKEY`
    /// - `MONARCH_FROST_<KEY_ID>_VERIFYING_SHARES` (`1:<64-hex>,2:<64-hex>,3:<64-hex>`)
    /// - `MONARCH_FROST_<KEY_ID>_THRESHOLD` (default `2`)
    pub fn from_env(key_id: &str) -> Result<Option<Self>, String> {
        let prefix = format!("MONARCH_FROST_{}", key_id.trim().to_ascii_uppercase());
        let pk_raw = match std::env::var(format!("{prefix}_GROUP_PUBKEY")) {
            Ok(v) if !v.trim().is_empty() => v,
            _ => return Ok(None),
        };
        let vs_raw = std::env::var(format!("{prefix}_VERIFYING_SHARES"))
            .map_err(|_| format!("missing {prefix}_VERIFYING_SHARES"))?;
        let threshold: u16 = std::env::var(format!("{prefix}_THRESHOLD"))
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(2);
        let urls_raw = std::env::var("MONARCH_FROST_URLS")
            .or_else(|_| std::env::var("MONARCH_ORACLE_URLS"))
            .map_err(|_| "missing MONARCH_FROST_URLS / MONARCH_ORACLE_URLS".to_string())?;
        let api_key = std::env::var("MONARCH_FROST_API_KEY")
            .or_else(|_| std::env::var("MONARCH_ORACLE_API_KEY"))
            .unwrap_or_default();

        let urls: Vec<String> = urls_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if urls.len() < threshold as usize {
            return Err(format!(
                "MONARCH_FROST_URLS has {} URLs, fewer than threshold {threshold}",
                urls.len()
            ));
        }

        let group_public_key = decode_32_hex(&pk_raw)?;
        let verifying_shares = parse_verifying_shares_csv(&vs_raw)?;
        if verifying_shares.len() < threshold as usize {
            return Err(format!(
                "{prefix}_VERIFYING_SHARES has fewer pinned shares than threshold {threshold}"
            ));
        }

        Ok(Some(Self {
            key_id: key_id.trim().to_string(),
            threshold,
            urls,
            api_key: Zeroizing::new(api_key.trim().to_string()),
            group_public_key,
            verifying_shares,
        }))
    }

    pub fn group_pubkey_hex(&self) -> String {
        HEXLOWER.encode(&self.group_public_key)
    }

    pub fn group_pubkey_base64(&self) -> String {
        BASE64.encode(&self.group_public_key)
    }

    /// Runs 2-round RFC 9591 FROST signing over HTTP against the configured Monarch
    /// nodes and returns a strictly verified 64-byte RFC 8032 Ed25519 signature.
    pub fn sign_sync(&self, message: &[u8]) -> Result<[u8; FROST_SIGNATURE_LEN], String> {
        let api_key = self.api_key.clone();
        self.sign_with_transport(message, move |url, path, body| {
            http_post_json(url, path, &api_key, body)
        })
    }

    /// Pluggable-transport 2-round FROST signing (used by production HTTP and unit tests).
    pub fn sign_with_transport<F>(
        &self,
        message: &[u8],
        mut transport: F,
    ) -> Result<[u8; FROST_SIGNATURE_LEN], String>
    where
        F: FnMut(&str, &str, &[u8]) -> Result<JsonValue, String>,
    {
        let r1_body = serde_json::to_vec(&json!({ "key_id": self.key_id }))
            .map_err(|e| format!("failed to serialize FROST commit request: {e}"))?;
        let expected_pk_hex = self.group_pubkey_hex();

        struct SelectedCommit {
            url: String,
            node_id: u16,
            nonce_id: String,
            commitment: FrostSigningCommitment,
        }

        let mut selected: Vec<SelectedCommit> = Vec::new();
        for url in &self.urls {
            if selected.len() >= self.threshold as usize {
                break;
            }
            let Ok(resp) = transport(url, "/api/v1/frost/commit", &r1_body) else {
                continue;
            };
            let Some(node_id) = resp
                .get("node_id")
                .and_then(|v| v.as_u64())
                .map(|n| n as u16)
            else {
                continue;
            };
            if !self.verifying_shares.contains_key(&node_id)
                || selected.iter().any(|s| s.node_id == node_id)
            {
                continue;
            }
            let Some(pk_hex) = resp.get("group_pubkey_hex").and_then(|v| v.as_str()) else {
                continue;
            };
            if !pk_hex.eq_ignore_ascii_case(&expected_pk_hex) {
                continue;
            }
            let Some(nonce_id) = resp.get("nonce_id").and_then(|v| v.as_str()) else {
                continue;
            };
            let (Some(h_hex), Some(b_hex)) = (
                resp.get("hiding_hex").and_then(|v| v.as_str()),
                resp.get("binding_hex").and_then(|v| v.as_str()),
            ) else {
                continue;
            };
            let (Ok(hiding), Ok(binding)) = (decode_32_hex(h_hex), decode_32_hex(b_hex)) else {
                continue;
            };
            selected.push(SelectedCommit {
                url: url.clone(),
                node_id,
                nonce_id: nonce_id.to_string(),
                commitment: FrostSigningCommitment {
                    node_id,
                    hiding,
                    binding,
                },
            });
        }

        if selected.len() < self.threshold as usize {
            return Err(format!(
                "FROST quorum unavailable for '{}': got {}/{} valid Round-1 commitments",
                self.key_id,
                selected.len(),
                self.threshold
            ));
        }

        selected.sort_by_key(|s| s.node_id);
        let commitments_wire: Vec<JsonValue> = selected
            .iter()
            .map(|s| {
                json!({
                    "node_id": s.node_id,
                    "hiding_hex": HEXLOWER.encode(&s.commitment.hiding),
                    "binding_hex": HEXLOWER.encode(&s.commitment.binding),
                })
            })
            .collect();
        let commitments: Vec<FrostSigningCommitment> =
            selected.iter().map(|s| s.commitment.clone()).collect();

        let msg_b64 = BASE64.encode(message);
        let mut sig_shares: Vec<FrostSignatureShare> = Vec::with_capacity(selected.len());

        for s in &selected {
            let r2_body = serde_json::to_vec(&json!({
                "key_id": self.key_id,
                "nonce_id": s.nonce_id,
                "message_b64": msg_b64,
                "commitments": commitments_wire,
            }))
            .map_err(|e| format!("failed to serialize FROST sign request: {e}"))?;

            let resp = transport(&s.url, "/api/v1/frost/sign", &r2_body)
                .map_err(|e| format!("FROST Round-2 failed on node {}: {e}", s.node_id))?;
            let resp_node_id = resp
                .get("node_id")
                .and_then(|v| v.as_u64())
                .map(|n| n as u16);
            if resp_node_id != Some(s.node_id) {
                return Err(format!(
                    "FROST Round-2 node_id mismatch on node {}",
                    s.node_id
                ));
            }
            let share_hex = resp
                .get("sig_share_hex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("missing sig_share_hex from node {}", s.node_id))?;
            let share = decode_32_hex(share_hex)?;
            sig_shares.push(FrostSignatureShare {
                node_id: s.node_id,
                share,
            });
        }

        frost_aggregate(
            &self.group_public_key,
            &self.verifying_shares,
            &commitments,
            message,
            &sig_shares,
        )
        .map_err(|e| format!("FROST signature verification/aggregation failed: {e}"))
    }
}

pub fn parse_verifying_shares_csv(raw: &str) -> Result<BTreeMap<u16, [u8; 32]>, String> {
    let mut map = BTreeMap::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (id_str, hex_str) = entry
            .split_once(':')
            .ok_or_else(|| format!("malformed verifying share entry '{entry}'"))?;
        let id: u16 = id_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid node_id in verifying share '{entry}'"))?;
        if id == 0 {
            return Err("node_id must be >= 1".to_string());
        }
        map.insert(id, decode_32_hex(hex_str)?);
    }
    Ok(map)
}

fn decode_32_hex(raw: &str) -> Result<[u8; 32], String> {
    let bytes = HEXLOWER_PERMISSIVE
        .decode(raw.trim().as_bytes())
        .map_err(|_| "malformed 32-byte hex string".to_string())?;
    if bytes.len() != 32 {
        return Err("expected 32-byte (64-char) hex string".to_string());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn is_allowed_mesh_plaintext_host(host_only: &str) -> bool {
    let clean = host_only.trim_matches(|c| c == '[' || c == ']');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match clean.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback() || (a == 100 && (64..=127).contains(&b))
        }
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

fn parse_http_host_port(base_url: &str) -> Result<(String, String), String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        format!("Monarch FROST client requires WireGuard/mesh http:// URL (got {trimmed})")
    })?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    if host_port.is_empty() {
        return Err("empty host in Monarch URL".to_string());
    }
    let host_only = if host_port.starts_with('[') {
        host_port.split(']').next().unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    if !is_allowed_mesh_plaintext_host(host_only) {
        return Err(format!(
            "Monarch FROST plaintext http:// URL must target loopback or WireGuard CGNAT (100.64.0.0/10), got {host_only}"
        ));
    }
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    Ok((host_port.to_string(), addr))
}

pub fn http_post_json(
    base_url: &str,
    path: &str,
    api_key: &str,
    body: &[u8],
) -> Result<JsonValue, String> {
    let (host_hdr, addr) = parse_http_host_port(base_url)?;
    let mut stream =
        TcpStream::connect(&addr).map_err(|e| format!("connect {addr} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(DEFAULT_CLIENT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DEFAULT_CLIENT_TIMEOUT));

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string());
    let mut nonce_bytes = [0u8; 16];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("OS entropy failed: {e}"))?;
    let nonce = HEXLOWER.encode(&nonce_bytes);
    let sig = compute_http_hmac_sha256_hex(api_key.as_bytes(), "POST", path, &ts, &nonce, body);
    let key_fp = HEXLOWER.encode(&Sha256::digest(api_key.trim().as_bytes())[..8]);

    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-Elektrine-Key-Id: sha256={key_fp}\r\n\
         X-Elektrine-Timestamp: {ts}\r\n\
         X-Elektrine-Nonce: {nonce}\r\n\
         X-Elektrine-Signature: {sig}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );

    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    const MAX_CLIENT_RESP_BYTES: u64 = 256 * 1024;
    let mut raw = Vec::new();
    stream
        .take(MAX_CLIENT_RESP_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("HTTP read failed: {e}"))?;
    if raw.len() as u64 > MAX_CLIENT_RESP_BYTES {
        return Err("HTTP response exceeded 256 KiB limit".to_string());
    }
    let raw_str = String::from_utf8(raw).map_err(|_| "non-UTF-8 HTTP response".to_string())?;
    let (resp_head, resp_body) = raw_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status: u16 = resp_head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(format!("HTTP {status}: {resp_body}"));
    }
    serde_json::from_str(resp_body).map_err(|e| format!("invalid JSON response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frost::{MonarchFrostState, generate_frost_ceremony};

    #[test]
    fn frost_quorum_client_signs_across_two_surviving_nodes_and_verifies() {
        let ceremony = generate_frost_ceremony("dkim", 2, 3).unwrap();
        let mut n1 = MonarchFrostState::default();
        let mut n3 = MonarchFrostState::default();
        n1.set_allowed_oracle_keys(&["dkim"]);
        n3.set_allowed_oracle_keys(&["dkim"]);
        n1.unseal_token(&ceremony.node_tokens[0].1, false).unwrap();
        n3.unseal_token(&ceremony.node_tokens[2].1, false).unwrap();

        let mut vs = BTreeMap::new();
        for (nid, hex_pk) in &ceremony.verifying_shares {
            vs.insert(*nid, decode_32_hex(hex_pk).unwrap());
        }
        let cfg = FrostQuorumConfig {
            key_id: "dkim".to_string(),
            threshold: 2,
            urls: vec![
                "http://servury.mesh:18081".to_string(),
                "http://vpsbg-down.mesh:18081".to_string(),
                "http://onidel.mesh:18081".to_string(),
            ],
            api_key: Zeroizing::new("test-key".to_string()),
            group_public_key: decode_32_hex(&ceremony.group_pubkey_hex).unwrap(),
            verifying_shares: vs,
        };

        let digest = [0x5Au8; 32];
        let sig = cfg
            .sign_with_transport(&digest, |url, path, body| {
                let mut buf = body.to_vec();
                let (st, resp) = match (url, path) {
                    ("http://vpsbg-down.mesh:18081", _) => return Err("timeout".to_string()),
                    ("http://servury.mesh:18081", "/api/v1/frost/commit") => {
                        n1.handle_commit(&mut buf, false)
                    }
                    ("http://servury.mesh:18081", "/api/v1/frost/sign") => {
                        n1.handle_sign(&mut buf, false)
                    }
                    ("http://onidel.mesh:18081", "/api/v1/frost/commit") => {
                        n3.handle_commit(&mut buf, false)
                    }
                    ("http://onidel.mesh:18081", "/api/v1/frost/sign") => {
                        n3.handle_sign(&mut buf, false)
                    }
                    _ => return Err("unknown route".to_string()),
                };
                if st == 200 {
                    Ok(resp)
                } else {
                    Err(format!("HTTP {st}: {resp}"))
                }
            })
            .expect("2-of-3 quorum client sign");

        assert_eq!(sig.len(), 64);
    }
}
