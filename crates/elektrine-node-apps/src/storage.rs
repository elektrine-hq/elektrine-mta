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
use elektrine_core::vault::derive_argon2id_raw;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const EXPORT_VERSION: &str = "elektrine-node-export-v2";
const EXPORT_ARGON2_M_COST_KIB: u32 = 65_536; // 64 MiB
const EXPORT_ARGON2_T_COST: u32 = 3;
const EXPORT_ARGON2_P_COST: u32 = 1;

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

    /// Persists an uploaded PDS blob under `<state_root>/blobs/<cid>.bin` and updates
    /// `blobs_index.json` when `retention == SealedNvme` (capped to keep ELKRAW01
    /// sealing within `stage-tree` limits).
    pub fn save_blob(
        &self,
        cid: &str,
        mime: &str,
        bytes: &[u8],
        max_persisted_total_bytes: usize,
    ) -> Result<(), String> {
        if self.retention == RetentionMode::RamOnly {
            return Ok(());
        }
        if cid.is_empty()
            || cid.len() > 128
            || !cid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("invalid blob cid".to_string());
        }
        let mut index: std::collections::BTreeMap<String, String> = self
            .load_json("blobs_index.json")
            .unwrap_or_default();
        let blobs_dir = self.state_root.join("blobs");
        fs::create_dir_all(&blobs_dir).map_err(|e| format!("create blobs dir failed: {e}"))?;

        let existing_total: usize = index
            .keys()
            .filter(|k| k.as_str() != cid)
            .filter_map(|k| fs::metadata(blobs_dir.join(format!("{k}.bin"))).ok())
            .map(|m| m.len() as usize)
            .sum();
        if existing_total.saturating_add(bytes.len()) > max_persisted_total_bytes {
            return Err("persisted blob storage quota exceeded".to_string());
        }

        let target = blobs_dir.join(format!("{cid}.bin"));
        let tmp = blobs_dir.join(format!("{cid}.bin.tmp"));
        fs::write(&tmp, bytes).map_err(|e| format!("write temp blob failed: {e}"))?;
        fs::rename(&tmp, &target).map_err(|e| format!("commit blob file failed: {e}"))?;
        index.insert(cid.to_string(), mime.to_string());
        self.save_json("blobs_index.json", &index, false)
    }

    /// Loads persisted PDS blobs back into RAM on startup when `retention == SealedNvme`.
    pub fn load_blobs(&self) -> std::collections::HashMap<String, (String, Vec<u8>)> {
        let mut out = std::collections::HashMap::new();
        if self.retention == RetentionMode::RamOnly {
            return out;
        }
        let Some(index) =
            self.load_json::<std::collections::BTreeMap<String, String>>("blobs_index.json")
        else {
            return out;
        };
        let blobs_dir = self.state_root.join("blobs");
        for (cid, mime) in index {
            if cid.is_empty()
                || !cid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                continue;
            }
            if let Ok(bytes) = fs::read(blobs_dir.join(format!("{cid}.bin"))) {
                out.insert(cid, (mime, bytes));
            }
        }
        out
    }
}

/// Encrypts a JSON snapshot for client-keyed Soma backup export using
/// XChaCha20-Poly1305 keyed via Argon2id (64 MiB, t=3, p=1).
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

    let key: Zeroizing<[u8; 32]> = derive_argon2id_raw(
        passphrase.as_bytes(),
        &salt,
        EXPORT_ARGON2_M_COST_KIB,
        EXPORT_ARGON2_T_COST,
        EXPORT_ARGON2_P_COST,
    )
    .map_err(|_| "snapshot Argon2id key derivation failed".to_string())?;

    let cipher = XChaCha20Poly1305::new((&*key).into());
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: EXPORT_VERSION.as_bytes(),
            },
        )
        .map_err(|_| "snapshot AEAD encryption failed".to_string())?;

    Ok(serde_json::json!({
        "version": EXPORT_VERSION,
        "cipher": "xchacha20poly1305",
        "kdf": "argon2id",
        "kdf_params": {
            "m_cost_kib": EXPORT_ARGON2_M_COST_KIB,
            "t_cost": EXPORT_ARGON2_T_COST,
            "p_cost": EXPORT_ARGON2_P_COST
        },
        "salt_b64": BASE64.encode(&salt),
        "nonce_b64": BASE64.encode(&nonce),
        "ciphertext_b64": BASE64.encode(&ct)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_snapshot_roundtrips_with_argon2id_and_xchacha20poly1305() {
        let snap = encrypt_export_snapshot(b"{\"posts\":[]}", "correct-horse-battery").unwrap();
        assert_eq!(snap["version"], EXPORT_VERSION);
        assert_eq!(snap["kdf"], "argon2id");
        assert_eq!(snap["kdf_params"]["m_cost_kib"], EXPORT_ARGON2_M_COST_KIB);
        assert_eq!(snap["kdf_params"]["t_cost"], EXPORT_ARGON2_T_COST);
        assert_eq!(snap["kdf_params"]["p_cost"], EXPORT_ARGON2_P_COST);

        let salt = BASE64
            .decode(snap["salt_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let nonce = BASE64
            .decode(snap["nonce_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let ct = BASE64
            .decode(snap["ciphertext_b64"].as_str().unwrap().as_bytes())
            .unwrap();

        let key = derive_argon2id_raw(
            b"correct-horse-battery",
            &salt,
            EXPORT_ARGON2_M_COST_KIB,
            EXPORT_ARGON2_T_COST,
            EXPORT_ARGON2_P_COST,
        )
        .unwrap();
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let nonce_arr: [u8; 24] = nonce.try_into().unwrap();
        let pt = cipher
            .decrypt(
                (&nonce_arr).into(),
                Payload {
                    msg: &ct,
                    aad: EXPORT_VERSION.as_bytes(),
                },
            )
            .unwrap();
        assert_eq!(pt, b"{\"posts\":[]}");

        // Wrong passphrase must fail AEAD authentication.
        let wrong_key = derive_argon2id_raw(
            b"wrong-horse-battery!!",
            &salt,
            EXPORT_ARGON2_M_COST_KIB,
            EXPORT_ARGON2_T_COST,
            EXPORT_ARGON2_P_COST,
        )
        .unwrap();
        let wrong_cipher = XChaCha20Poly1305::new((&*wrong_key).into());
        assert!(wrong_cipher
            .decrypt(
                (&nonce_arr).into(),
                Payload {
                    msg: &ct,
                    aad: EXPORT_VERSION.as_bytes(),
                },
            )
            .is_err());
    }
}
