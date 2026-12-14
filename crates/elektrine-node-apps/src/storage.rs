//! Dual-mode persistence layer for `arblarg_node` and `social_pds`:
//!
//! - `RetentionMode::RamOnly`: keeps all messages/posts strictly in SEV-SNP
//!   encrypted RAM (bounded ring buffer). Rebooting cryptographically vaporizes
//!   history. Optionally writes only the domain identity key into
//!   `/var/lib/elektrine-node-apps/` when `persistent_identity` is enabled so
//!   federation peers do not quarantine rotated keys as `replaced`.
//! - `RetentionMode::SealedNvme`: atomically writes state under
//!   `/var/lib/elektrine-node-apps/<app>/state.json` (RAM tmpfs inside the UKI).
//!   A separate root-owned `elektrine-seal-node-apps-state.timer` seals the
//!   directory into the `ELKRAW01` `node-apps-state` A/B vault via `uki-seal`,
//!   keeping network-facing daemons strictly `PrivateDevices=true` /
//!   `DevicePolicy=closed` with zero access to `/dev/sev-guest` or raw disks.

use std::fs;
use std::path::PathBuf;

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionMode {
    RamOnly,
    SealedNvme,
}

impl RetentionMode {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sealed_nvme" | "sealed" | "persistent" => Self::SealedNvme,
            _ => Self::RamOnly,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RamOnly => "ram",
            Self::SealedNvme => "sealed_nvme",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SealedStoreConfig {
    pub retention: RetentionMode,
    pub state_root: PathBuf,
}

impl SealedStoreConfig {
    pub fn from_env(app_subdir: &str) -> Self {
        let retention = RetentionMode::parse(
            &std::env::var("NODE_APP_RETENTION").unwrap_or_else(|_| "ram".to_string()),
        );
        let base_root = std::env::var("NODE_APP_STATE_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/var/lib/elektrine-node-apps"));
        Self {
            retention,
            state_root: base_root.join(app_subdir),
        }
    }

    pub fn load_json<T: for<'de> Deserialize<'de>>(&self, filename: &str) -> Option<T> {
        let path = self.state_root.join(filename);
        let raw = fs::read(&path).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// Atomically writes `value` into `state_root/filename` when
    /// `retention == SealedNvme` (or when `force_identity` is true for sealing
    /// only a domain signing key). The root-owned `elektrine-seal-node-apps-state`
    /// systemd timer seals this tmpfs subtree into `ELKRAW01`.
    pub fn save_json<T: Serialize>(
        &self,
        filename: &str,
        value: &T,
        force_identity: bool,
    ) -> Result<(), String> {
        if self.retention == RetentionMode::RamOnly && !force_identity {
            return Ok(());
        }
        fs::create_dir_all(&self.state_root)
            .map_err(|e| format!("create state dir failed: {e}"))?;
        let bytes =
            serde_json::to_vec(value).map_err(|e| format!("serialize state failed: {e}"))?;
        let path = self.state_root.join(filename);
        let tmp = self.state_root.join(format!("{filename}.tmp"));
        fs::write(&tmp, &bytes).map_err(|e| format!("write temp state failed: {e}"))?;
        fs::rename(&tmp, &path).map_err(|e| format!("commit state file failed: {e}"))?;
        Ok(())
    }
}

/// Encrypts a JSON snapshot for client-keyed Soma backup export using
/// XChaCha20-Poly1305 keyed via BLAKE3(passphrase).
pub fn encrypt_export_snapshot(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<serde_json::Value, String> {
    if passphrase.len() < 12 {
        return Err("export passphrase must be at least 12 characters".to_string());
    }
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|e| format!("rng failed: {e}"))?;
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|e| format!("rng failed: {e}"))?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"elektrine-node-export-v1\0");
    hasher.update(&salt);
    hasher.update(passphrase.as_bytes());
    let key = *hasher.finalize().as_bytes();

    let cipher = XChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: b"elektrine-node-export-v1",
            },
        )
        .map_err(|_| "snapshot AEAD encryption failed".to_string())?;

    Ok(serde_json::json!({
        "version": "elektrine-node-export-v1",
        "cipher": "xchacha20poly1305",
        "salt_b64": BASE64.encode(&salt),
        "nonce_b64": BASE64.encode(&nonce),
        "ciphertext_b64": BASE64.encode(&ct)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_snapshot_roundtrips_with_xchacha20poly1305() {
        let snap = encrypt_export_snapshot(b"{\"posts\":[]}", "correct-horse-battery").unwrap();
        let salt = BASE64
            .decode(snap["salt_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let nonce = BASE64
            .decode(snap["nonce_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let ct = BASE64
            .decode(snap["ciphertext_b64"].as_str().unwrap().as_bytes())
            .unwrap();

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"elektrine-node-export-v1\0");
        hasher.update(&salt);
        hasher.update(b"correct-horse-battery");
        let key = *hasher.finalize().as_bytes();
        let cipher = XChaCha20Poly1305::new((&key).into());
        let nonce_arr: [u8; 24] = nonce.try_into().unwrap();
        let pt = cipher
            .decrypt(
                (&nonce_arr).into(),
                Payload {
                    msg: &ct,
                    aad: b"elektrine-node-export-v1",
                },
            )
            .unwrap();
        assert_eq!(pt, b"{\"posts\":[]}");
    }
}
