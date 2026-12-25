//! RFC 9576-9578 Privacy Pass Type `0x0002` (Publicly Verifiable Blind RSA-2048,
//! `RSABSSA-SHA384-PSS-Deterministic`, `Nk = 256`, `sLen = 48`) edge verifier
//! with bounded in-RAM single-use replay protection.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use data_encoding::BASE64URL_NOPAD;
use rsa::pkcs8::DecodePublicKey;
use rsa::pss::{Signature, VerifyingKey};
use rsa::signature::Verifier;
use rsa::PublicKey;
use sha2::{Digest, Sha256, Sha384};

pub const TOKEN_TYPE_BLIND_RSA: u16 = 0x0002;
pub const NONCE_LEN: usize = 32;
pub const CHALLENGE_DIGEST_LEN: usize = 32;
pub const KEY_ID_LEN: usize = 32;
pub const NK_LEN: usize = 256;
pub const TOKEN_INPUT_LEN: usize = 2 + NONCE_LEN + CHALLENGE_DIGEST_LEN + KEY_ID_LEN;
pub const TOKEN_LEN: usize = TOKEN_INPUT_LEN + NK_LEN;
const MAX_REPLAY_CACHE_ENTRIES: usize = 262_144;

#[derive(Debug, Clone)]
pub struct PrivacyPassKeySet {
    keys: HashMap<[u8; KEY_ID_LEN], PublicKey>,
}

impl Default for PrivacyPassKeySet {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivacyPassKeySet {
    pub fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    pub fn from_spki_b64url_list(encoded_keys: &[String]) -> Self {
        let mut keys = HashMap::new();
        for raw in encoded_keys {
            let trimmed = raw.trim().trim_end_matches('=');
            let Ok(spki_der) = BASE64URL_NOPAD.decode(trimmed.as_bytes()) else {
                continue;
            };
            let Ok(pub_key) = PublicKey::from_public_key_der(&spki_der) else {
                continue;
            };
            let kid: [u8; KEY_ID_LEN] = Sha256::digest(&spki_der).into();
            keys.insert(kid, pub_key);
        }
        Self { keys }
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn get(&self, kid: &[u8; KEY_ID_LEN]) -> Option<&PublicKey> {
        self.keys.get(kid)
    }

    pub fn first_key_id(&self) -> Option<[u8; KEY_ID_LEN]> {
        self.keys.keys().next().copied()
    }
}

#[derive(Debug, Default)]
struct ReplayWindow {
    by_kid: HashMap<[u8; KEY_ID_LEN], HashSet<[u8; 32]>>,
    total_entries: usize,
}

impl ReplayWindow {
    fn check_and_insert(
        &mut self,
        kid: [u8; KEY_ID_LEN],
        fingerprint: [u8; 32],
        active_keys: &PrivacyPassKeySet,
    ) -> bool {
        if self
            .by_kid
            .get(&kid)
            .is_some_and(|set| set.contains(&fingerprint))
        {
            return false;
        }
        if self.total_entries >= MAX_REPLAY_CACHE_ENTRIES {
            // O(1) drop of retired (inactive) issuer key buckets without scanning active entries.
            self.by_kid.retain(|entry_kid, set| {
                if active_keys.get(entry_kid).is_some() {
                    true
                } else {
                    self.total_entries = self.total_entries.saturating_sub(set.len());
                    false
                }
            });
            if self.total_entries >= MAX_REPLAY_CACHE_ENTRIES {
                // Fail closed rather than allowing replay of still-active tokens.
                return false;
            }
        }
        if self.by_kid.entry(kid).or_default().insert(fingerprint) {
            self.total_entries += 1;
        }
        true
    }
}

#[derive(Debug, Default)]
pub struct PrivacyPassVerifier {
    replay: Mutex<ReplayWindow>,
}

impl PrivacyPassVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses an RFC 9577 `Authorization: PrivateToken token="<base64url>"`
    /// header, verifies the challenge digest for `expected_host` and the
    /// RSASSA-PSS-SHA384 signature against `key_set`, and enforces single-use
    /// redemption in bounded RAM.
    pub fn verify_authorization_header(
        &self,
        auth_header: &str,
        expected_host: &str,
        key_set: &PrivacyPassKeySet,
    ) -> bool {
        if key_set.is_empty() || expected_host.trim().is_empty() {
            return false;
        }
        let Some(token_bytes) = parse_private_token_header(auth_header) else {
            return false;
        };
        let expected_digest = expected_challenge_digest(expected_host);
        self.verify_token_bytes(&token_bytes, &expected_digest, key_set)
    }

    pub fn verify_token_bytes(
        &self,
        token: &[u8],
        expected_challenge_digest: &[u8; CHALLENGE_DIGEST_LEN],
        key_set: &PrivacyPassKeySet,
    ) -> bool {
        if token.len() != TOKEN_LEN {
            return false;
        }
        let token_type = u16::from_be_bytes([token[0], token[1]]);
        if token_type != TOKEN_TYPE_BLIND_RSA {
            return false;
        }
        let nonce = &token[2..2 + NONCE_LEN];
        let challenge_digest = &token[2 + NONCE_LEN..2 + NONCE_LEN + CHALLENGE_DIGEST_LEN];
        let mut diff = 0u8;
        for (&a, &b) in challenge_digest.iter().zip(expected_challenge_digest.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return false;
        }
        let mut kid = [0u8; KEY_ID_LEN];
        kid.copy_from_slice(&token[2 + NONCE_LEN + CHALLENGE_DIGEST_LEN..TOKEN_INPUT_LEN]);

        let Some(pub_key) = key_set.get(&kid) else {
            return false;
        };

        let token_input = &token[..TOKEN_INPUT_LEN];
        let sig_bytes = &token[TOKEN_INPUT_LEN..];
        let Ok(sig) = Signature::try_from(sig_bytes) else {
            return false;
        };
        let verifying_key = VerifyingKey::<Sha384>::new(pub_key.clone());
        if verifying_key.verify(token_input, &sig).is_err() {
            return false;
        }

        let mut hasher = Sha256::new();
        hasher.update(b"elektrine-pp-redeem-v1:");
        hasher.update(kid);
        hasher.update(nonce);
        let fp: [u8; 32] = hasher.finalize().into();

        match self.replay.lock() {
            Ok(mut guard) => guard.check_and_insert(kid, fp, key_set),
            Err(_) => false,
        }
    }
}

/// Builds the canonical RFC 9578 `TokenChallenge` bytes for `issuer_host`.
pub fn build_token_challenge_bytes(issuer_host: &str) -> Vec<u8> {
    let host_clean = issuer_host.trim().to_ascii_lowercase();
    let host_bytes = host_clean.as_bytes();
    let mut challenge = Vec::with_capacity(4 + host_bytes.len() + 3);
    challenge.extend_from_slice(&TOKEN_TYPE_BLIND_RSA.to_be_bytes());
    challenge.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    challenge.extend_from_slice(host_bytes);
    challenge.push(0); // empty redemption_context
    challenge.extend_from_slice(&0u16.to_be_bytes()); // empty origin_info
    challenge
}

/// Computes `SHA-256(TokenChallenge)` bound into RFC 9578 `Token.challenge_digest`.
pub fn expected_challenge_digest(issuer_host: &str) -> [u8; CHALLENGE_DIGEST_LEN] {
    Sha256::digest(build_token_challenge_bytes(issuer_host)).into()
}

/// Builds an RFC 9577 `WWW-Authenticate: PrivateToken challenge="<b64url>", token-key="<b64url>"`
/// header value for edge PoW challenge responses.
pub fn build_www_authenticate_header(issuer_host: &str, token_key_b64url: &str) -> String {
    let challenge = build_token_challenge_bytes(issuer_host);
    let chal_b64 = BASE64URL_NOPAD.encode(&challenge);
    format!("PrivateToken challenge=\"{chal_b64}\", token-key=\"{token_key_b64url}\"")
}

/// Extracts and base64url-decodes the `token` parameter from an RFC 9577
/// `Authorization: PrivateToken token=...` header.
pub fn parse_private_token_header(header: &str) -> Option<Vec<u8>> {
    let trimmed = header.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("PrivateToken ") {
        r
    } else if trimmed.len() > 13 && trimmed[..13].eq_ignore_ascii_case("privatetoken ") {
        &trimmed[13..]
    } else {
        return None;
    };

    for param in rest.split(',') {
        let p = param.trim();
        if let Some((k, v)) = p.split_once('=')
            && k.trim().eq_ignore_ascii_case("token")
        {
            let clean = v.trim().trim_matches('"').trim_end_matches('=');
            return BASE64URL_NOPAD.decode(clean.as_bytes()).ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::pss::SigningKey;
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    use rsa::PrivateKey;

    struct TestRng(u64);
    impl rsa::rand_core::TryRng for TestRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.try_next_u64()? as u32)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            Ok(x)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                let bytes = self.try_next_u64()?.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }
    impl rsa::rand_core::TryCryptoRng for TestRng {}

    #[test]
    fn verifies_valid_rfc9578_blind_rsa_token_and_blocks_replay_and_forgeries() {
        let mut rng = TestRng(0x1234_5678_9abc_def1);
        let priv_key = PrivateKey::new(&mut rng, 2048).expect("keygen");
        let pub_key = PublicKey::from(&priv_key);
        let spki_der = pub_key.to_public_key_der().expect("spki").into_vec();
        let spki_b64 = BASE64URL_NOPAD.encode(&spki_der);
        let kid: [u8; 32] = Sha256::digest(&spki_der).into();

        let key_set = PrivacyPassKeySet::from_spki_b64url_list(std::slice::from_ref(&spki_b64));
        assert_eq!(key_set.len(), 1);

        let nonce = [0x42u8; 32];
        let challenge_digest = expected_challenge_digest("elektrine.com");
        let mut token_input = Vec::with_capacity(TOKEN_INPUT_LEN);
        token_input.extend_from_slice(&TOKEN_TYPE_BLIND_RSA.to_be_bytes());
        token_input.extend_from_slice(&nonce);
        token_input.extend_from_slice(&challenge_digest);
        token_input.extend_from_slice(&kid);

        let signing_key = SigningKey::<Sha384>::new(priv_key);
        let sig = signing_key.sign_with_rng(&mut rng, &token_input);
        let mut token = token_input.clone();
        token.extend_from_slice(&sig.to_bytes());
        assert_eq!(token.len(), TOKEN_LEN);

        let auth_hdr = format!("PrivateToken token=\"{}\"", BASE64URL_NOPAD.encode(&token));
        let verifier = PrivacyPassVerifier::new();

        // Cross-origin challenge_digest mismatch is rejected BEFORE consuming replay slot.
        assert!(!verifier.verify_authorization_header(&auth_hdr, "other.example", &key_set));

        // First redemption for the bound host passes.
        assert!(verifier.verify_authorization_header(&auth_hdr, "elektrine.com", &key_set));
        // Second redemption of exact same token is blocked as replay.
        assert!(!verifier.verify_authorization_header(&auth_hdr, "elektrine.com", &key_set));

        // Tampered token fails signature check.
        let mut forged = token.clone();
        forged[10] ^= 0xff;
        let forged_hdr = format!("PrivateToken token=\"{}\"", BASE64URL_NOPAD.encode(&forged));
        assert!(!verifier.verify_authorization_header(&forged_hdr, "elektrine.com", &key_set));

        // WWW-Authenticate header format check.
        let www = build_www_authenticate_header("elektrine.com", &spki_b64);
        assert!(www.starts_with("PrivateToken challenge=\""));
        assert!(www.contains(&format!("token-key=\"{spki_b64}\"")));
    }

    #[test]
    fn replay_window_drops_retired_kid_buckets_in_o1_and_protects_active_keys() {
        let mut rng = TestRng(0xCAFE_BABE_1234_5678);
        let priv_key = PrivateKey::new(&mut rng, 2048).expect("keygen");
        let pub_key = PublicKey::from(&priv_key);
        let spki_der = pub_key.to_public_key_der().expect("spki").into_vec();
        let spki_b64 = BASE64URL_NOPAD.encode(&spki_der);
        let active_kid: [u8; 32] = Sha256::digest(&spki_der).into();
        let retired_kid = [0x99u8; 32];
        let key_set = PrivacyPassKeySet::from_spki_b64url_list(std::slice::from_ref(&spki_b64));

        let mut win = ReplayWindow::default();
        // Saturate with retired_kid entries and one active_kid entry.
        let mut retired_set = HashSet::with_capacity(MAX_REPLAY_CACHE_ENTRIES - 1);
        for i in 0..(MAX_REPLAY_CACHE_ENTRIES - 1) {
            let mut fp = [0u8; 32];
            fp[..8].copy_from_slice(&(i as u64).to_le_bytes());
            retired_set.insert(fp);
        }
        win.by_kid.insert(retired_kid, retired_set);
        win.total_entries = MAX_REPLAY_CACHE_ENTRIES - 1;
        assert!(win.check_and_insert(active_kid, [0xAAu8; 32], &key_set));
        assert_eq!(win.total_entries, MAX_REPLAY_CACHE_ENTRIES);

        // Next insert for active_kid drops retired_kid bucket cleanly and succeeds.
        assert!(win.check_and_insert(active_kid, [0xBBu8; 32], &key_set));
        assert!(!win.by_kid.contains_key(&retired_kid));
        assert_eq!(win.total_entries, 2);
        // Active token replay is still blocked.
        assert!(!win.check_and_insert(active_kid, [0xAAu8; 32], &key_set));
    }
}
