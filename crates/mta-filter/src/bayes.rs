//! Online, anonymized hashed-feature Naive Bayes spam classifier with
//! XChaCha20-Poly1305 sealed state persistence for TEEs.
//!
//! Designed so learned weights live strictly as sealed runtime data outside the
//! measured UKI binary: training updates weights in RAM and seals them to disk
//! without changing the AMD SEV-SNP launch measurement. Clients extract bucket
//! indices locally (never transmitting plaintext email content) and submit only
//! `{label, buckets}` to the TEE's training endpoint.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

static BAYES_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const BAYES_NUM_BUCKETS: usize = 4096;
pub const BAYES_MAX_BUCKETS_PER_DOC: usize = 256;
pub const BAYES_MAX_UNIGRAMS: usize = 128;
pub const BAYES_MAX_BIGRAMS: usize = 128;
pub const BAYES_MIN_DOCS_PER_CLASS: u32 = 5;
pub const BAYES_MIN_BUCKET_OBS: u32 = 2;
pub const BAYES_DOMAIN_SEP: &[u8] = b"elektrine-bayes-v1\0";
const SEAL_MAGIC: &[u8; 8] = b"ELKBAY01";
const MAX_DOCS_BEFORE_HALVING: u32 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrainLabel {
    Spam,
    Ham,
}

impl TrainLabel {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "spam" | "junk" => Some(Self::Spam),
            "ham" | "not_spam" | "inbox" => Some(Self::Ham),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BayesScore {
    pub score: f64,
    pub matched_buckets: usize,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BayesStats {
    pub spam_docs: u32,
    pub ham_docs: u32,
    pub active_buckets: usize,
    pub active: bool,
    pub sealed: bool,
}

/// Anonymized aggregate bucket snapshot exported for client-side zero-knowledge
/// scoring of blind Split-MX messages. Contains only bucket IDs and integer
/// document counters; zero plaintext email tokens or user data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BayesModelSnapshot {
    pub version: u32,
    pub spam_docs: u32,
    pub ham_docs: u32,
    pub active: bool,
    pub min_docs_per_class: u32,
    pub min_bucket_obs: u32,
    /// Sparse list of `[bucket_id, spam_count, ham_count]` with
    /// `spam_count + ham_count >= BAYES_MIN_BUCKET_OBS`.
    pub buckets: Vec<[u32; 3]>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BayesPersistedState {
    version: u32,
    spam_docs: u32,
    ham_docs: u32,
    /// Sparse map of `bucket_id -> [spam_count, ham_count]`.
    counts: BTreeMap<u16, [u32; 2]>,
}

/// Thread-safe runtime Bayesian model held in TEE RAM with optional sealed
/// persistence on disk (`ELKBAY01` + XChaCha20-Poly1305).
pub struct BayesianModel {
    state: RwLock<BayesPersistedState>,
    persist_lock: Mutex<()>,
    dirty: AtomicBool,
    state_path: Option<PathBuf>,
    seal_key: Option<Zeroizing<[u8; 32]>>,
}

impl Drop for BayesianModel {
    fn drop(&mut self) {
        let _ = self.flush_if_dirty();
    }
}

impl BayesianModel {
    /// Creates a new in-memory Bayesian model (zero disk writes).
    pub fn in_memory() -> Self {
        Self {
            state: RwLock::new(BayesPersistedState {
                version: 1,
                ..Default::default()
            }),
            persist_lock: Mutex::new(()),
            dirty: AtomicBool::new(false),
            state_path: None,
            seal_key: None,
        }
    }

    /// Opens or creates a sealed Bayesian model backed by `state_path` and
    /// encrypted under `seal_key`. Missing files start cleanly at zero weights;
    /// corrupt or tampered files fail closed with an error.
    pub fn open_sealed(state_path: PathBuf, seal_key: [u8; 32]) -> Result<Self, String> {
        let key = Zeroizing::new(seal_key);
        let loaded = if state_path.exists() {
            let blob = fs::read(&state_path)
                .map_err(|e| format!("failed to read sealed bayes model: {e}"))?;
            unseal_state(&blob, &key)?
        } else {
            BayesPersistedState {
                version: 1,
                ..Default::default()
            }
        };

        Ok(Self {
            state: RwLock::new(loaded),
            persist_lock: Mutex::new(()),
            dirty: AtomicBool::new(false),
            state_path: Some(state_path),
            seal_key: Some(key),
        })
    }

    /// Loads from environment variables if configured:
    /// - `ELEKTRINE_BAYES_STATE_PATH`
    /// - `ELEKTRINE_BAYES_SEAL_KEY_HEX` (or `ELEKTRINE_STATE_SEAL_KEY_HEX`)
    ///
    /// Falls back to an in-memory model if unset.
    pub fn from_env() -> Result<Self, String> {
        let path_opt = std::env::var("ELEKTRINE_BAYES_STATE_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let key_hex_opt = std::env::var("ELEKTRINE_BAYES_SEAL_KEY_HEX")
            .or_else(|_| std::env::var("ELEKTRINE_STATE_SEAL_KEY_HEX"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        match (path_opt, key_hex_opt) {
            (Some(path), Some(hex_key)) => {
                let raw = data_encoding::HEXLOWER_PERMISSIVE
                    .decode(hex_key.as_bytes())
                    .map_err(|_| "invalid hex in ELEKTRINE_BAYES_SEAL_KEY_HEX".to_string())?;
                let key: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| "ELEKTRINE_BAYES_SEAL_KEY_HEX must be 32 bytes".to_string())?;
                Self::open_sealed(PathBuf::from(path), key)
            }
            _ => Ok(Self::in_memory()),
        }
    }

    /// Updates the model with an anonymized bucket vector (deduplicated and
    /// bounded to `BAYES_MAX_BUCKETS_PER_DOC`) and persists a sealed snapshot
    /// when configured.
    pub fn train_buckets(&self, label: TrainLabel, raw_buckets: &[u16]) -> Result<BayesStats, String> {
        let mut unique = BTreeSet::new();
        for &b in raw_buckets {
            if (b as usize) < BAYES_NUM_BUCKETS {
                unique.insert(b);
                if unique.len() >= BAYES_MAX_BUCKETS_PER_DOC {
                    break;
                }
            }
        }
        if unique.is_empty() {
            return Err("empty_feature_vector".to_string());
        }

        {
            let mut st = self.state.write().unwrap();
            match label {
                TrainLabel::Spam => st.spam_docs = st.spam_docs.saturating_add(1),
                TrainLabel::Ham => st.ham_docs = st.ham_docs.saturating_add(1),
            }
            for bucket in unique {
                let entry = st.counts.entry(bucket).or_insert([0, 0]);
                match label {
                    TrainLabel::Spam => entry[0] = entry[0].saturating_add(1),
                    TrainLabel::Ham => entry[1] = entry[1].saturating_add(1),
                }
            }
            if st.spam_docs >= MAX_DOCS_BEFORE_HALVING || st.ham_docs >= MAX_DOCS_BEFORE_HALVING {
                st.spam_docs = (st.spam_docs / 2).max(1);
                st.ham_docs = (st.ham_docs / 2).max(1);
                st.counts.retain(|_, pair| {
                    pair[0] /= 2;
                    pair[1] /= 2;
                    pair[0] > 0 || pair[1] > 0
                });
            }
        }

        if self.state_path.is_some() && self.seal_key.is_some() {
            self.dirty.store(true, Ordering::Release);
        }

        Ok(self.stats())
    }

    /// Flushes the in-memory Bayesian state to its sealed file if any training
    /// updates have occurred since the last flush. Called periodically in the
    /// background and on drop so individual training requests never block on
    /// synchronous disk fsyncs.
    pub fn flush_if_dirty(&self) -> Result<bool, String> {
        let (Some(path), Some(key)) = (&self.state_path, &self.seal_key) else {
            return Ok(false);
        };
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(false);
        }
        let _persist_guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = self.state.read().unwrap().clone();
        match seal_state(&snapshot, key).and_then(|sealed| write_atomic(path, &sealed)) {
            Ok(()) => Ok(true),
            Err(err) => {
                self.dirty.store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    /// Convenience helper for local/testing plaintext training (extracts buckets
    /// locally in RAM and discards plaintext).
    pub fn train_text(&self, label: TrainLabel, text: &str) -> Result<BayesStats, String> {
        let buckets = extract_feature_buckets(text);
        self.train_buckets(label, &buckets)
    }

    /// Scores extracted message text against the runtime Bayesian model.
    /// Returns score `0.0` (`active: false`) until both classes have reached
    /// `BAYES_MIN_DOCS_PER_CLASS`.
    pub fn score_text(&self, text: &str) -> BayesScore {
        let buckets = extract_feature_buckets(text);
        self.score_buckets(&buckets)
    }

    /// Scores a pre-extracted bucket vector. Output is conservatively clamped to
    /// `[-3.0, 4.5]` so Bayesian weights complement auth/DNSBL/heuristics
    /// without causing single-signal false rejections.
    pub fn score_buckets(&self, buckets: &[u16]) -> BayesScore {
        let st = self.state.read().unwrap();
        if st.spam_docs < BAYES_MIN_DOCS_PER_CLASS || st.ham_docs < BAYES_MIN_DOCS_PER_CLASS {
            return BayesScore {
                score: 0.0,
                matched_buckets: 0,
                active: false,
            };
        }

        let spam_denom = f64::from(st.spam_docs) + 2.0;
        let ham_denom = f64::from(st.ham_docs) + 2.0;

        let mut log_odds_sum = 0.0f64;
        let mut matched = 0usize;
        let mut seen = BTreeSet::new();

        for &b in buckets {
            if !seen.insert(b) {
                continue;
            }
            if let Some(&[s_cnt, h_cnt]) = st.counts.get(&b) {
                if s_cnt.saturating_add(h_cnt) < BAYES_MIN_BUCKET_OBS {
                    continue;
                }
                let p_spam = (f64::from(s_cnt) + 1.0) / spam_denom;
                let p_ham = (f64::from(h_cnt) + 1.0) / ham_denom;
                log_odds_sum += (p_spam / p_ham).ln();
                matched += 1;
            }
        }

        if matched == 0 {
            return BayesScore {
                score: 0.0,
                matched_buckets: 0,
                active: true,
            };
        }

        // Scale mean log-odds smoothly by sqrt(matched) so long messages cannot
        // saturate the score by repetition alone.
        let mean = log_odds_sum / (matched as f64);
        let scaled = mean * (matched as f64).sqrt().min(4.0);

        BayesScore {
            score: scaled.clamp(-3.0, 4.5),
            matched_buckets: matched,
            active: true,
        }
    }

    pub fn stats(&self) -> BayesStats {
        let st = self.state.read().unwrap();
        BayesStats {
            spam_docs: st.spam_docs,
            ham_docs: st.ham_docs,
            active_buckets: st.counts.len(),
            active: st.spam_docs >= BAYES_MIN_DOCS_PER_CLASS
                && st.ham_docs >= BAYES_MIN_DOCS_PER_CLASS,
            sealed: self.state_path.is_some() && self.seal_key.is_some(),
        }
    }

    /// Exports an anonymized aggregate snapshot of bucket counters so browser
    /// clients can run the exact same Naive Bayes score locally on blind
    /// Split-MX messages after decryption.
    pub fn export_snapshot(&self) -> BayesModelSnapshot {
        let st = self.state.read().unwrap();
        let active = st.spam_docs >= BAYES_MIN_DOCS_PER_CLASS
            && st.ham_docs >= BAYES_MIN_DOCS_PER_CLASS;
        let buckets = st
            .counts
            .iter()
            .filter_map(|(&bucket_id, &[s_cnt, h_cnt])| {
                if s_cnt.saturating_add(h_cnt) >= BAYES_MIN_BUCKET_OBS {
                    Some([u32::from(bucket_id), s_cnt, h_cnt])
                } else {
                    None
                }
            })
            .collect();
        BayesModelSnapshot {
            version: st.version.max(1),
            spam_docs: st.spam_docs,
            ham_docs: st.ham_docs,
            active,
            min_docs_per_class: BAYES_MIN_DOCS_PER_CLASS,
            min_bucket_obs: BAYES_MIN_BUCKET_OBS,
            buckets,
        }
    }
}

/// Deterministic, cross-language feature bucket extractor (bit-for-bit identical
/// across Rust `mta-filter`, Elixir `Elektrine.Email.SpamTraining`, and browser
/// `bayes_features.js`):
///
/// 1. Truncate input safely at 64 KiB UTF-8 boundary and lowercase ASCII.
/// 2. Split on non-ASCII-alphanumeric chars; keep tokens of length `3..=32`.
/// 3. Take first `128` unique unigrams (`"u:" + tok`) and first `128` unique
///    adjacent bigrams (`"b:" + t1 + " " + t2`).
/// 4. Map each feature to `u16::from_be_bytes(SHA256("elektrine-bayes-v1\0" || feature)[0..2]) & 0x0FFF`.
pub fn extract_feature_buckets(text: &str) -> Vec<u16> {
    let mut end = text.len().min(64 * 1024);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let lower = Zeroizing::new(text[..end].to_ascii_lowercase());

    let mut tokens: Vec<&str> = Vec::with_capacity(256);
    for tok in lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 3 && t.len() <= 32)
    {
        tokens.push(tok);
        if tokens.len() >= 512 {
            break;
        }
    }

    let mut buckets = BTreeSet::new();
    let mut uni_seen = BTreeSet::new();
    for &tok in &tokens {
        if uni_seen.len() >= BAYES_MAX_UNIGRAMS {
            break;
        }
        if uni_seen.insert(tok) {
            buckets.insert(hash_feature_bucket(&format!("u:{tok}")));
        }
    }

    let mut bi_seen = BTreeSet::new();
    for pair in tokens.windows(2) {
        if bi_seen.len() >= BAYES_MAX_BIGRAMS {
            break;
        }
        let key = format!("b:{} {}", pair[0], pair[1]);
        if bi_seen.insert(key.clone()) {
            buckets.insert(hash_feature_bucket(&key));
        }
    }

    buckets.into_iter().collect()
}

pub fn hash_feature_bucket(feature: &str) -> u16 {
    let mut hasher = Sha256::new();
    hasher.update(BAYES_DOMAIN_SEP);
    hasher.update(feature.as_bytes());
    let digest = hasher.finalize();
    u16::from_be_bytes([digest[0], digest[1]]) & 0x0FFF
}

fn seal_state(state: &BayesPersistedState, key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let plain = Zeroizing::new(
        serde_json::to_vec(state).map_err(|e| format!("bayes serialize failed: {e}"))?,
    );
    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("rng failed: {e}"))?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plain.as_slice(),
                aad: SEAL_MAGIC,
            },
        )
        .map_err(|_| "bayes seal encrypt failed".to_string())?;

    let mut out = Vec::with_capacity(SEAL_MAGIC.len() + nonce_bytes.len() + ct.len());
    out.extend_from_slice(SEAL_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unseal_state(blob: &[u8], key: &[u8; 32]) -> Result<BayesPersistedState, String> {
    if blob.len() < SEAL_MAGIC.len() + 24 + 16 || &blob[..SEAL_MAGIC.len()] != SEAL_MAGIC {
        return Err("invalid sealed bayes header".to_string());
    }
    let nonce_arr: [u8; 24] = blob[SEAL_MAGIC.len()..SEAL_MAGIC.len() + 24]
        .try_into()
        .map_err(|_| "invalid sealed bayes nonce".to_string())?;
    let nonce = XNonce::from(nonce_arr);
    let ct = &blob[SEAL_MAGIC.len() + 24..];
    let cipher = XChaCha20Poly1305::new(key.into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ct,
                    aad: SEAL_MAGIC,
                },
            )
            .map_err(|_| "sealed bayes decryption failed".to_string())?,
    );
    serde_json::from_slice(&plain).map_err(|e| format!("invalid sealed bayes payload: {e}"))
}

fn unique_tmp_path(path: &Path) -> PathBuf {
    let seq = BAYES_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bayes.enc");
    let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create bayes dir failed: {e}"))?;
    }
    let tmp = unique_tmp_path(path);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> Result<(), String> {
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("create bayes tmp failed: {e}"))?;
        file.write_all(bytes)
            .map_err(|e| format!("write bayes tmp failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync bayes tmp failed: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename bayes tmp failed: {err}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_feature_bucket_is_stable_cross_language_vector() {
        // Cross-checked against Elixir :crypto.hash(:sha256, "elektrine-bayes-v1\0u:invoice")
        // and browser WebCrypto SHA-256.
        let b = hash_feature_bucket("u:invoice");
        assert!(b < 4096);
        let digest = Sha256::digest(b"elektrine-bayes-v1\0u:invoice");
        let expected = u16::from_be_bytes([digest[0], digest[1]]) & 0x0FFF;
        assert_eq!(b, expected);
    }

    #[test]
    fn online_training_separates_spam_from_ham_and_seals_across_restart() {
        let tmp = std::env::temp_dir().join(format!(
            "elektrine-bayes-test-{}.enc",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        let key = [0x42u8; 32];

        {
            let model = BayesianModel::open_sealed(tmp.clone(), key).unwrap();
            assert!(!model.stats().active);

            for i in 0..6 {
                model
                    .train_text(
                        TrainLabel::Spam,
                        &format!("exclusive crypto casino bonus claim free jackpot now {i}"),
                    )
                    .unwrap();
                model
                    .train_text(
                        TrainLabel::Ham,
                        &format!("quarterly engineering roadmap review meeting notes attached {i}"),
                    )
                    .unwrap();
            }

            let stats = model.stats();
            assert!(stats.active);
            assert!(stats.sealed);
            assert_eq!(stats.spam_docs, 6);
            assert_eq!(stats.ham_docs, 6);
        }

        // Reload sealed model with same key -> weights survive restart
        let reloaded = BayesianModel::open_sealed(tmp.clone(), key).unwrap();
        let spam_res = reloaded.score_text("claim free crypto casino jackpot bonus");
        let ham_res = reloaded.score_text("engineering roadmap meeting notes review");
        assert!(spam_res.active);
        assert!(
            spam_res.score > 1.5,
            "expected positive spam score, got {spam_res:?}"
        );
        assert!(
            ham_res.score < -1.0,
            "expected negative ham score, got {ham_res:?}"
        );

        // Wrong key fails closed
        let wrong = BayesianModel::open_sealed(tmp.clone(), [0x99u8; 32]);
        assert!(wrong.is_err());

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn concurrent_sealed_training_preserves_all_updates_without_tmp_races() {
        use std::sync::Arc;
        let tmp = std::env::temp_dir().join(format!(
            "elektrine-bayes-concurrent-{}.enc",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        let key = [0x55u8; 32];
        let model = Arc::new(BayesianModel::open_sealed(tmp.clone(), key).unwrap());

        let mut handles = Vec::new();
        for t in 0..8u16 {
            let m = Arc::clone(&model);
            handles.push(std::thread::spawn(move || {
                for i in 0..10u16 {
                    let b = (t * 20 + i) % 4096;
                    m.train_buckets(TrainLabel::Spam, &[b]).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(model.flush_if_dirty().unwrap());
        let reloaded = BayesianModel::open_sealed(tmp.clone(), key).unwrap();
        assert_eq!(reloaded.stats().spam_docs, 80);
        let _ = fs::remove_file(&tmp);
    }
}
