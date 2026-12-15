//! Sovereign Dual-Protocol Social Node (`social_pds`):
//! - ActivityPub Actor/Inbox/Outbox/Followers with real RSA-2048 `publicKeyPem`
//!   + `rsa-sha256` HTTP Signatures, remote actor key resolution & caching,
//!     RFC 7231 `Date` freshness (±300s), raw-body SHA-256 `Digest`, replay cache,
//!     and defederation blocklist.
//! - Bluesky ATProto PDS with real DAG-CBOR + CIDv1 (`bafyrei...`) + signed
//!   CARv1 repository export (`com.atproto.sync.getRepo`) + `requestCrawl` ping.
//! - Mastodon Client API (`/api/v1/*`) + clean interactive IndieWeb frontend.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use data_encoding::{BASE64, BASE64URL_NOPAD};
use ed25519_dalek::{SigningKey, Verifier as EdVerifier, VerifyingKey};
use elektrine_core::edge_seal::generate_rsa_2048_spki_keypair;
use rsa::pkcs1v15::{Signature as RsaSig, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey};
use rsa::signature::{SignatureEncoding, Signer as RsaSigner};
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::atproto::{
    cid_to_string, decode_base58btc, encode_bsky_post_record, export_repo_car,
    generate_p256_keypair,
};
use crate::http::{HttpRequest, HttpResponse, serve};
use crate::ssrf::{parse_https_url, safe_https_get_same_host, safe_https_post};
use crate::storage::{RetentionMode, SealedStoreConfig, encrypt_export_snapshot};
use crate::theme::{ThemeConfig, escape_html};
use crate::timefmt::{format_http_date, format_rfc3339, parse_http_date, unix_now};

const MAX_REPLAY_KEYS: usize = 4096;
const MAX_CLOCK_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialPost {
    pub id: String,
    pub rkey: String,
    pub cid: String,
    pub author_handle: String,
    pub content: String,
    pub title: Option<String>,
    pub link_url: Option<String>,
    pub visibility: String,
    pub created_at: String,
    pub created_ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialIdentity {
    pub handle: String,
    pub did: String,
    pub ed25519_secret_b64: String,
    pub ed25519_public_b64: String,
    pub rsa_private_pkcs8_b64: String,
    pub rsa_public_pem: String,
    #[serde(default)]
    pub p256_private_pkcs8_b64: String,
    #[serde(default)]
    pub p256_public_multibase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CachedActorKey {
    RsaPem(String),
    Ed25519B64Url(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialPersistedState {
    pub theme: ThemeConfig,
    pub char_limit: usize,
    pub rel_me_links: Vec<String>,
    pub blocked_domains: BTreeSet<String>,
    pub followers: BTreeSet<String>,
    pub posts: Vec<SocialPost>,
    pub cached_actor_keys: HashMap<String, CachedActorKey>,
}

pub struct SocialPdsRuntime {
    pub domain: String,
    pub handle_domain: String,
    pub profile_url: String,
    pub admin_token: String,
    pub atproto_relay_url: Option<String>,
    pub retention: RetentionMode,
    pub sev_snp_attested: bool,
    pub store: SealedStoreConfig,
    pub identity: SocialIdentity,
    pub state: RwLock<SocialPersistedState>,
    pub replay_cache: RwLock<HashMap<String, u64>>,
}

impl SocialPdsRuntime {
    pub fn from_env() -> Result<Self, String> {
        let domain = std::env::var("SOCIAL_PDS_DOMAIN")
            .or_else(|_| std::env::var("NODE_HOSTNAME"))
            .unwrap_or_else(|_| "social.localhost".to_string())
            .trim()
            .to_ascii_lowercase();
        let handle_domain = std::env::var("SOCIAL_PDS_HANDLE_DOMAIN")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| domain.clone());
        let handle = std::env::var("SOCIAL_PDS_HANDLE")
            .unwrap_or_else(|_| "me".to_string())
            .trim()
            .to_ascii_lowercase();
        let admin_token = std::env::var("SOCIAL_PDS_ADMIN_TOKEN")
            .or_else(|_| std::env::var("NODE_API_KEY"))
            .unwrap_or_default();
        let char_limit = std::env::var("SOCIAL_PDS_CHAR_LIMIT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(5000)
            .clamp(280, 50_000);
        let sev_snp_attested = std::path::Path::new("/dev/sev-guest").exists()
            || matches!(
                std::env::var("NODE_SEV_SNP_ATTESTED")
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .as_str(),
                "1" | "true"
            );
        let store = SealedStoreConfig::from_env("social-pds");
        let env_theme = std::env::var("NODE_THEME_JSON")
            .ok()
            .and_then(|raw| ThemeConfig::from_json_str(&raw).ok());

        Self::new(
            domain,
            handle_domain,
            handle,
            admin_token,
            char_limit,
            sev_snp_attested,
            store,
            env_theme,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        domain: String,
        handle_domain: String,
        handle: String,
        admin_token: String,
        char_limit: usize,
        sev_snp_attested: bool,
        store: SealedStoreConfig,
        env_theme: Option<ThemeConfig>,
    ) -> Result<Self, String> {
        let retention = store.retention;
        let identity = if let Some(mut saved) = store.load_json::<SocialIdentity>("identity.json") {
            if saved.p256_private_pkcs8_b64.is_empty() || saved.p256_public_multibase.is_empty() {
                let (p256_pkcs8, p256_multibase) = generate_p256_keypair()?;
                saved.p256_private_pkcs8_b64 = BASE64.encode(&p256_pkcs8);
                saved.p256_public_multibase = p256_multibase;
                if retention == RetentionMode::SealedNvme {
                    let _ = store.save_json("identity.json", &saved, true);
                }
            }
            saved
        } else {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|e| format!("rng failed: {e}"))?;
            let sk = SigningKey::from_bytes(&seed);

            let (rsa_sk, raw_rsa_pub_pem) = generate_rsa_2048_spki_keypair()
                .map_err(|e| format!("RSA-2048 keygen failed: {e}"))?;
            let rsa_pub_pem = format_rfc7468_spki_pem(&raw_rsa_pub_pem);
            let pkcs8_der = rsa_sk
                .to_pkcs8_der()
                .map_err(|e| format!("RSA PKCS#8 encode failed: {e}"))?;

            let (p256_pkcs8, p256_multibase) = generate_p256_keypair()?;

            let id = SocialIdentity {
                handle: sanitize_handle(&handle),
                did: format!("did:web:{handle_domain}"),
                ed25519_secret_b64: BASE64URL_NOPAD.encode(&sk.to_bytes()),
                ed25519_public_b64: BASE64URL_NOPAD.encode(sk.verifying_key().as_bytes()),
                rsa_private_pkcs8_b64: BASE64.encode(pkcs8_der.as_bytes()),
                rsa_public_pem: rsa_pub_pem,
                p256_private_pkcs8_b64: BASE64.encode(&p256_pkcs8),
                p256_public_multibase: p256_multibase,
            };
            if retention == RetentionMode::SealedNvme {
                let _ = store.save_json("identity.json", &id, true);
            }
            id
        };

        let mut persisted = if retention == RetentionMode::SealedNvme {
            store.load_json::<SocialPersistedState>("state.json")
        } else {
            None
        }
        .unwrap_or_else(|| {
            let mut theme = env_theme
                .clone()
                .unwrap_or_else(|| ThemeConfig::for_preset("paper"));
            if theme.title == "Sovereign Node" {
                theme.title = format!("@{}@{}", identity.handle, handle_domain);
            }
            SocialPersistedState {
                theme: theme.sanitized(),
                char_limit,
                rel_me_links: Vec::new(),
                blocked_domains: BTreeSet::new(),
                followers: BTreeSet::new(),
                posts: Vec::new(),
                cached_actor_keys: HashMap::new(),
            }
        });

        if let Some(t) = env_theme {
            persisted.theme = t.sanitized();
        }

        let atproto_relay_url = std::env::var("ATPROTO_RELAY_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| s.starts_with("https://"))
            .or_else(|| Some("https://bsky.network".to_string()));

        let profile_url = std::env::var("SOCIAL_PDS_PROFILE_URL")
            .ok()
            .map(|u| u.trim().to_string())
            .filter(|u| u.starts_with("https://") && !u.contains('\r') && !u.contains('\n'))
            .unwrap_or_else(|| format!("https://elektrine.com/@{}", identity.handle));

        Ok(Self {
            domain,
            handle_domain,
            profile_url,
            admin_token,
            atproto_relay_url,
            retention,
            sev_snp_attested,
            store,
            identity,
            state: RwLock::new(persisted),
            replay_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn ed25519_signing_key(&self) -> Result<SigningKey, String> {
        let bytes = BASE64URL_NOPAD
            .decode(self.identity.ed25519_secret_b64.as_bytes())
            .map_err(|_| "corrupt Ed25519 signing key".to_string())?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "invalid Ed25519 key length".to_string())?;
        Ok(SigningKey::from_bytes(&arr))
    }

    pub fn rsa_signing_key(&self) -> Result<RsaPrivateKey, String> {
        let der = BASE64
            .decode(self.identity.rsa_private_pkcs8_b64.as_bytes())
            .map_err(|_| "corrupt RSA signing key".to_string())?;
        RsaPrivateKey::from_pkcs8_der(&der).map_err(|e| format!("RSA PKCS#8 decode: {e}"))
    }

    pub fn is_admin(&self, req: &HttpRequest) -> bool {
        if self.admin_token.is_empty() {
            return false;
        }
        let Some(tok) = req.bearer_token() else {
            return false;
        };
        tok.len() == self.admin_token.len()
            && bool::from(tok.as_bytes().ct_eq(self.admin_token.as_bytes()))
    }

    pub fn create_post(
        &self,
        content: String,
        title: Option<String>,
        link_url: Option<String>,
        visibility: String,
    ) -> Result<SocialPost, String> {
        let mut st = self.state.write().unwrap();
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err("content cannot be empty".to_string());
        }
        if trimmed.chars().count() > st.char_limit {
            return Err(format!("content exceeds {} char limit", st.char_limit));
        }
        let now = unix_now();
        let created_at = format_rfc3339(now);
        let (cid_bytes, _) = encode_bsky_post_record(trimmed, &created_at);
        let cid = cid_to_string(&cid_bytes);
        let post = SocialPost {
            id: format!("https://{}/posts/{}", self.domain, uuid::Uuid::new_v4()),
            rkey: format!("{now:x}-{}", &uuid::Uuid::new_v4().to_string()[..6]),
            cid,
            author_handle: format!("@{}@{}", self.identity.handle, self.handle_domain),
            content: trimmed.to_string(),
            title: title
                .map(|t| t.trim().chars().take(140).collect())
                .filter(|s: &String| !s.is_empty()),
            link_url: link_url
                .map(|u| u.trim().to_string())
                .filter(|u| u.starts_with("https://") && u.len() <= 1024),
            visibility: match visibility.as_str() {
                "public" | "unlisted" | "followers" | "direct" => visibility,
                _ => "public".to_string(),
            },
            created_at,
            created_ts: now,
        };
        st.posts.push(post.clone());
        let _ = self.store.save_json("state.json", &*st, false);
        Ok(post)
    }

    pub fn build_create_activity(&self, post: &SocialPost) -> serde_json::Value {
        let actor_uri = format!("https://{}/users/{}", self.domain, self.identity.handle);
        serde_json::json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": format!("{}/activity", post.id),
            "type": "Create",
            "actor": actor_uri,
            "published": post.created_at,
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "cc": [format!("{actor_uri}/followers")],
            "object": {
                "id": post.id,
                "type": "Note",
                "attributedTo": actor_uri,
                "content": format!("<p>{}</p>", escape_html(&post.content)),
                "published": post.created_at,
                "to": ["https://www.w3.org/ns/activitystreams#Public"]
            }
        })
    }

    /// Signs an outbound ActivityPub delivery with Mastodon-compatible
    /// `rsa-sha256` HTTP Signatures + RFC 7231 `Date` + raw-body `Digest`.
    pub fn sign_outbound_activity_headers(
        &self,
        inbox_url: &str,
        body: &[u8],
    ) -> Result<Vec<(String, String)>, String> {
        let parsed = parse_https_url(inbox_url)?;
        let rsa_sk = self.rsa_signing_key()?;
        let signer = RsaSigningKey::<Sha256>::new(rsa_sk);

        let digest_hdr = format!("SHA-256={}", BASE64.encode(&Sha256::digest(body)));
        let date_hdr = format_http_date(unix_now());
        let signing_string = format!(
            "(request-target): post {}\nhost: {}\ndate: {}\ndigest: {}",
            parsed.path_and_query, parsed.host, date_hdr, digest_hdr
        );
        let sig = signer.sign(signing_string.as_bytes());
        let sig_b64 = BASE64.encode(&sig.to_bytes());
        let key_id = format!(
            "https://{}/users/{}#main-key",
            self.domain, self.identity.handle
        );
        let sig_hdr = format!(
            "keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig_b64}\""
        );

        Ok(vec![
            ("Date".to_string(), date_hdr),
            ("Digest".to_string(), digest_hdr),
            ("Signature".to_string(), sig_hdr),
        ])
    }

    /// Fetches and caches a remote ActivityPub actor's public key (`publicKeyPem`
    /// or `publicKeyMultibase`) via our SSRF-guarded HTTPS client.
    pub async fn resolve_remote_actor_key(&self, key_id: &str) -> Result<CachedActorKey, String> {
        if let Some(cached) = self
            .state
            .read()
            .unwrap()
            .cached_actor_keys
            .get(key_id)
            .cloned()
        {
            return Ok(cached);
        }
        let actor_url = key_id.split('#').next().unwrap_or(key_id);
        let expected_host = parse_https_url(actor_url)?.host;
        let resp = safe_https_get_same_host(
            actor_url,
            "application/activity+json, application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"",
            256 * 1024,
        )
        .await?;
        if resp.status != 200 {
            return Err(format!("remote actor key fetch HTTP {}", resp.status));
        }
        let final_host = parse_https_url(&resp.final_url)?.host;
        if final_host != expected_host {
            return Err("remote actor key fetch redirected across hosts".to_string());
        }
        let doc: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|_| "invalid remote actor JSON".to_string())?;
        parse_remote_actor_document_key(&doc, actor_url, key_id)
    }

    /// Single-gate ActivityPub inbound verification:
    /// 1. Raw-body SHA-256 `Digest` check before JSON parse
    /// 2. Required signed headers (`(request-target)`, `host`, `date`, `digest`)
    /// 3. RFC 7231 `Date` freshness check (±300s)
    /// 4. Defederation blocklist check by `keyId` origin host
    /// 5. Replay protection keyed by `(keyId, date, digest)`
    /// 6. RSA-SHA256 or Ed25519 cryptographic signature verification (fetching
    ///    remote actor key via SSRF-safe HTTPS when not yet cached)
    pub async fn verify_inbound_activity(&self, req: &HttpRequest) -> Result<serde_json::Value, String> {
        let sig_hdr = req
            .header("signature")
            .ok_or_else(|| "missing Signature header".to_string())?;
        let digest_hdr = req
            .header("digest")
            .ok_or_else(|| "missing Digest header".to_string())?;
        let date_hdr = req
            .header("date")
            .ok_or_else(|| "missing Date header".to_string())?;
        let host_hdr = req
            .header("host")
            .ok_or_else(|| "missing Host header".to_string())?;

        // 0. Verify signed/sent Host matches this node's authoritative domain.
        let sent_host = host_hdr
            .trim()
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let expected_domain = self
            .domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if sent_host.is_empty() || sent_host != expected_domain {
            return Err("Host header does not match node domain".to_string());
        }

        // 1. Raw-body SHA-256 digest verification.
        let expected_digest = format!("SHA-256={}", BASE64.encode(&Sha256::digest(&req.body)));
        if !bool::from(digest_hdr.as_bytes().ct_eq(expected_digest.as_bytes())) {
            return Err("raw body Digest mismatch".to_string());
        }

        // 2. RFC 7231 Date freshness check.
        let req_ts = parse_http_date(date_hdr).ok_or_else(|| "invalid RFC 7231 Date header".to_string())?;
        if unix_now().abs_diff(req_ts) > MAX_CLOCK_SKEW_SECS as u64 {
            return Err("stale ActivityPub Date header".to_string());
        }

        // 3. Parse Signature parameters & enforce required signed headers.
        let params = parse_http_signature_params(sig_hdr);
        let key_id = params
            .get("keyId")
            .ok_or_else(|| "missing keyId in Signature".to_string())?;
        let sig_b64 = params
            .get("signature")
            .ok_or_else(|| "missing signature value".to_string())?;
        let headers_list: Vec<&str> = params
            .get("headers")
            .ok_or_else(|| "missing headers list in Signature".to_string())?
            .split_whitespace()
            .collect();
        for required in ["(request-target)", "host", "date", "digest"] {
            if !headers_list.iter().any(|h| h.eq_ignore_ascii_case(required)) {
                return Err(format!("missing required signed header: {required}"));
            }
        }

        // 4. Enforce defederation blocklist.
        let origin_host = extract_host_from_https(key_id)
            .ok_or_else(|| "keyId must be an https:// actor key URI".to_string())?;
        if self.state.read().unwrap().blocked_domains.contains(&origin_host) {
            return Err("origin domain is defederated".to_string());
        }

        // 5. Read-only replay check (do not mutate cache before signature verifies).
        let rkey = format!("{key_id}|{date_hdr}|{digest_hdr}");
        {
            let now = unix_now();
            let cache = self.replay_cache.read().unwrap();
            if let Some(&seen_ts) = cache.get(&rkey)
                && now.saturating_sub(seen_ts) <= MAX_CLOCK_SKEW_SECS as u64
            {
                return Err("replayed ActivityPub delivery".to_string());
            }
        }

        // 6. Resolve key (cache or remote SSRF-safe fetch) and verify RSA-SHA256 or Ed25519.
        let signing_string =
            build_http_signing_string(&headers_list, req, host_hdr, date_hdr, digest_hdr);
        let sig_bytes = BASE64
            .decode(sig_b64.as_bytes())
            .map_err(|_| "invalid signature base64".to_string())?;
        let actor_key = self.resolve_remote_actor_key(key_id).await?;
        match &actor_key {
            CachedActorKey::RsaPem(pem) => {
                let pk = decode_rsa_public_pem(pem)?;
                let verifier = RsaVerifyingKey::<Sha256>::new(pk);
                let rsa_sig = RsaSig::try_from(sig_bytes.as_slice())
                    .map_err(|_| "invalid RSA signature length".to_string())?;
                EdVerifier::verify(&verifier, signing_string.as_bytes(), &rsa_sig)
                    .map_err(|_| "RSA-SHA256 HTTP signature verification failed".to_string())?;
            }
            CachedActorKey::Ed25519B64Url(pub_b64) => {
                let pk_bytes = BASE64URL_NOPAD
                    .decode(pub_b64.as_bytes())
                    .map_err(|_| "invalid actor Ed25519 key".to_string())?;
                let vk = VerifyingKey::from_bytes(
                    &pk_bytes
                        .try_into()
                        .map_err(|_| "invalid Ed25519 key length".to_string())?,
                )
                .map_err(|_| "invalid Ed25519 key".to_string())?;
                let sig = ed25519_dalek::Signature::from_slice(&sig_bytes)
                    .map_err(|_| "invalid Ed25519 signature bytes".to_string())?;
                vk.verify_strict(signing_string.as_bytes(), &sig)
                    .map_err(|_| "Ed25519 HTTP signature verification failed".to_string())?;
            }
        }

        // Cache verified actor key (bounded) and record replay entry ONLY AFTER signature verifies.
        {
            let mut st = self.state.write().unwrap();
            if st.cached_actor_keys.len() < 4096 || st.cached_actor_keys.contains_key(key_id) {
                st.cached_actor_keys.insert(key_id.to_string(), actor_key);
            }
        }
        {
            let now = unix_now();
            let mut cache = self.replay_cache.write().unwrap();
            cache.retain(|_, ts| now.saturating_sub(*ts) <= MAX_CLOCK_SKEW_SECS as u64);
            if cache.contains_key(&rkey) {
                return Err("replayed ActivityPub delivery".to_string());
            }
            if cache.len() >= MAX_REPLAY_KEYS {
                return Err("replay cache saturated".to_string());
            }
            cache.insert(rkey, now);
        }

        let activity: serde_json::Value =
            serde_json::from_slice(&req.body).map_err(|_| "invalid activity JSON".to_string())?;
        // Bind `activity.actor` to the verified HTTP signature `keyId` so a remote
        // signer cannot forge Follow/Create activities on behalf of another actor or host.
        if let Some(actor_uri) = activity.get("actor").and_then(|v| v.as_str()) {
            let actor_host = extract_host_from_https(actor_uri)
                .ok_or_else(|| "activity actor must be an https:// URI".to_string())?;
            if actor_host != origin_host {
                return Err("activity actor host does not match Signature keyId host".to_string());
            }
            let key_base = key_id.split('#').next().unwrap_or(key_id).trim_end_matches('/');
            let actor_base = actor_uri.trim_end_matches('/');
            if key_base != actor_base && !key_base.starts_with(&format!("{actor_base}/")) {
                return Err("activity actor URI does not match Signature keyId".to_string());
            }
        }
        Ok(activity)
    }

    pub fn build_accept_activity(&self, follow_activity: &serde_json::Value) -> serde_json::Value {
        let actor = format!("https://{}/users/{}", self.domain, self.identity.handle);
        let accept_id = format!("{actor}/accepts/{}", uuid::Uuid::new_v4());
        serde_json::json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": accept_id,
            "type": "Accept",
            "actor": actor,
            "object": follow_activity
        })
    }

    pub fn spawn_accept_follow(rt: Arc<Self>, follower_actor: String, follow_activity: serde_json::Value) {
        let trimmed = follower_actor.trim_end_matches('/');
        if !trimmed.starts_with("https://") {
            return;
        }
        let inbox = format!("{trimmed}/inbox");
        tokio::spawn(async move {
            let blocked = rt.state.read().unwrap().blocked_domains.clone();
            if let Some(host) = extract_host_from_https(&inbox)
                && blocked.contains(&host)
            {
                return;
            }
            let accept = rt.build_accept_activity(&follow_activity);
            let body = serde_json::to_vec(&accept).unwrap_or_default();
            if let Ok(headers) = rt.sign_outbound_activity_headers(&inbox, &body) {
                let _ = safe_https_post(
                    &inbox,
                    "application/activity+json; charset=utf-8",
                    &headers,
                    &body,
                )
                .await;
            }
        });
    }

    pub fn spawn_outbound_fanout(rt: Arc<Self>, post: SocialPost) {
        if post.visibility != "public" {
            return;
        }
        tokio::spawn(async move {
            let activity = rt.build_create_activity(&post);
            let body = serde_json::to_vec(&activity).unwrap_or_default();

            let (inboxes, blocked) = {
                let st = rt.state.read().unwrap();
                let targets: Vec<String> = st
                    .followers
                    .iter()
                    .filter_map(|actor| {
                        let trimmed = actor.trim_end_matches('/');
                        if trimmed.starts_with("https://") {
                            Some(format!("{trimmed}/inbox"))
                        } else {
                            None
                        }
                    })
                    .collect();
                (targets, st.blocked_domains.clone())
            };

            for inbox in inboxes {
                if let Some(host) = extract_host_from_https(&inbox)
                    && blocked.contains(&host)
                {
                    continue;
                }
                if let Ok(headers) = rt.sign_outbound_activity_headers(&inbox, &body) {
                    let _ = safe_https_post(
                        &inbox,
                        "application/activity+json; charset=utf-8",
                        &headers,
                        &body,
                    )
                    .await;
                }
            }

            if let Some(relay_base) = &rt.atproto_relay_url {
                let crawl_url = format!("{relay_base}/xrpc/com.atproto.sync.requestCrawl");
                let crawl_body = serde_json::to_vec(&serde_json::json!({
                    "hostname": rt.domain
                }))
                .unwrap_or_default();
                let _ = safe_https_post(&crawl_url, "application/json", &[], &crawl_body).await;
            }
        });
    }

    pub async fn handle(self: &Arc<Self>, req: HttpRequest) -> HttpResponse {
        let actor_path = format!("/users/{}", self.identity.handle);
        let outbox_path = format!("{actor_path}/outbox");
        let followers_path = format!("{actor_path}/followers");
        let inbox_path = format!("{actor_path}/inbox");
        let profile_path = format!("/@{}", self.identity.handle);

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/health") => HttpResponse::json(
                200,
                &serde_json::json!({
                    "ok": true,
                    "role": "social_pds",
                    "domain": self.domain,
                    "handle": format!("@{}@{}", self.identity.handle, self.handle_domain),
                    "did": self.identity.did,
                    "retention": self.retention.as_str(),
                    "sev_snp_attested": self.sev_snp_attested
                }),
            ),
            ("GET", "/.well-known/webfinger") => {
                let expected = format!("acct:{}@{}", self.identity.handle, self.handle_domain);
                let alt = format!("acct:{}@{}", self.identity.handle, self.domain);
                let resource = req
                    .query_param("resource")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if resource != expected && resource != alt {
                    return HttpResponse::json(404, &serde_json::json!({"error": "not_found"}));
                }
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "subject": expected,
                        "aliases": [format!("https://{}{}", self.domain, actor_path)],
                        "links": [
                            {
                                "rel": "self",
                                "type": "application/activity+json",
                                "href": format!("https://{}{}", self.domain, actor_path)
                            },
                            {
                                "rel": "http://webfinger.net/rel/profile-page",
                                "type": "text/html",
                                "href": format!("https://{}{}", self.domain, profile_path)
                            }
                        ]
                    }),
                )
            }
            ("GET", "/.well-known/nodeinfo") => HttpResponse::json(
                200,
                &serde_json::json!({
                    "links": [{
                        "rel": "http://nodeinfo.diaspora.software/ns/schema/2.0",
                        "href": format!("https://{}/nodeinfo/2.0", self.domain)
                    }]
                }),
            ),
            ("GET", "/nodeinfo/2.0") => {
                let st = self.state.read().unwrap();
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "version": "2.0",
                        "software": { "name": "elektrine-social-pds", "version": "1.0.0" },
                        "protocols": ["activitypub", "atproto"],
                        "usage": {
                            "users": { "total": 1, "activeMonth": 1, "activeHalfyear": 1 },
                            "localPosts": st.posts.len()
                        },
                        "openRegistrations": false,
                        "metadata": {
                            "sevSnpAttested": self.sev_snp_attested,
                            "retentionMode": self.retention.as_str(),
                            "did": self.identity.did
                        }
                    }),
                )
            }
            ("GET", p) if p == actor_path => {
                let st = self.state.read().unwrap();
                HttpResponse::activity_json(
                    200,
                    &serde_json::json!({
                        "@context": [
                            "https://www.w3.org/ns/activitystreams",
                            "https://w3id.org/security/v1"
                        ],
                        "id": format!("https://{}{}", self.domain, actor_path),
                        "type": "Person",
                        "preferredUsername": self.identity.handle,
                        "name": st.theme.title,
                        "summary": st.theme.tagline,
                        "url": self.profile_url,
                        "inbox": format!("https://{}{}", self.domain, inbox_path),
                        "outbox": format!("https://{}{}", self.domain, outbox_path),
                        "followers": format!("https://{}{}", self.domain, followers_path),
                        "publicKey": {
                            "id": format!("https://{}{}#main-key", self.domain, actor_path),
                            "owner": format!("https://{}{}", self.domain, actor_path),
                            "publicKeyPem": self.identity.rsa_public_pem
                        }
                    }),
                )
            }
            ("GET", p) if p == outbox_path => {
                let st = self.state.read().unwrap();
                let items: Vec<serde_json::Value> = st
                    .posts
                    .iter()
                    .rev()
                    .filter(|p| p.visibility == "public")
                    .take(50)
                    .map(|p| self.build_create_activity(p))
                    .collect();
                HttpResponse::activity_json(
                    200,
                    &serde_json::json!({
                        "@context": "https://www.w3.org/ns/activitystreams",
                        "id": format!("https://{}{}", self.domain, outbox_path),
                        "type": "OrderedCollection",
                        "totalItems": items.len(),
                        "orderedItems": items
                    }),
                )
            }
            ("GET", p) if p == followers_path => {
                let st = self.state.read().unwrap();
                HttpResponse::activity_json(
                    200,
                    &serde_json::json!({
                        "@context": "https://www.w3.org/ns/activitystreams",
                        "id": format!("https://{}{}", self.domain, followers_path),
                        "type": "OrderedCollection",
                        "totalItems": st.followers.len()
                    }),
                )
            }
            ("POST", p) if p == inbox_path || p == "/inbox" => {
                match self.verify_inbound_activity(&req).await {
                    Ok(activity) => {
                        let local_actor_uri = format!("https://{}{}", self.domain, actor_path);
                        let target_ok = activity["object"]
                            .as_str()
                            .map(|o| o.trim_end_matches('/') == local_actor_uri.trim_end_matches('/'))
                            .unwrap_or(false);
                        if activity["type"].as_str() == Some("Follow")
                            && target_ok
                            && let Some(actor) = activity["actor"].as_str()
                        {
                            let added_or_existing = {
                                let mut st = self.state.write().unwrap();
                                if st.followers.contains(actor) || st.followers.len() < 100_000 {
                                    st.followers.insert(actor.to_string());
                                    let _ = self.store.save_json("state.json", &*st, false);
                                    true
                                } else {
                                    false
                                }
                            };
                            if added_or_existing {
                                Self::spawn_accept_follow(
                                    Arc::clone(self),
                                    actor.to_string(),
                                    activity.clone(),
                                );
                            }
                        }
                        HttpResponse::json(202, &serde_json::json!({"ok": true}))
                    }
                    Err(reason) => {
                        let status = if reason == "replay cache saturated" {
                            429
                        } else {
                            401
                        };
                        HttpResponse::json(status, &serde_json::json!({"ok": false, "error": reason}))
                    }
                }
            }
            // -- Bluesky ATProto PDS -------------------------------------------
            ("GET", "/.well-known/atproto-did") => HttpResponse::text(
                200,
                "text/plain; charset=utf-8",
                self.identity.did.as_bytes(),
            ),
            ("GET", "/.well-known/did.json") => HttpResponse::json(
                200,
                &serde_json::json!({
                    "@context": [
                        "https://www.w3.org/ns/did/v1",
                        "https://w3id.org/security/multikey/v1"
                    ],
                    "id": self.identity.did,
                    "alsoKnownAs": [format!("at://{}", self.handle_domain)],
                    "verificationMethod": [{
                        "id": format!("{}#atproto", self.identity.did),
                        "type": "Multikey",
                        "controller": self.identity.did,
                        "publicKeyMultibase": self.identity.p256_public_multibase
                    }],
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": format!("https://{}", self.domain)
                    }]
                }),
            ),
            ("GET", "/xrpc/com.atproto.server.describeServer") => HttpResponse::json(
                200,
                &serde_json::json!({
                    "did": self.identity.did,
                    "availableUserDomains": [self.handle_domain],
                    "inviteCodeRequired": true
                }),
            ),
            ("GET", "/xrpc/com.atproto.identity.resolveHandle") => {
                let handle = req
                    .query_param("handle")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if handle == self.handle_domain || handle == self.domain {
                    HttpResponse::json(200, &serde_json::json!({"did": self.identity.did}))
                } else {
                    HttpResponse::json(400, &serde_json::json!({"error": "InvalidRequest"}))
                }
            }
            ("GET", "/xrpc/com.atproto.repo.listRecords") => {
                let st = self.state.read().unwrap();
                let records: Vec<serde_json::Value> = st
                    .posts
                    .iter()
                    .rev()
                    .filter(|p| p.visibility == "public")
                    .map(|p| {
                        serde_json::json!({
                            "uri": format!("at://{}/app.bsky.feed.post/{}", self.identity.did, p.rkey),
                            "cid": p.cid,
                            "value": {
                                "$type": "app.bsky.feed.post",
                                "text": p.content,
                                "createdAt": p.created_at
                            }
                        })
                    })
                    .collect();
                HttpResponse::json(200, &serde_json::json!({"records": records}))
            }
            ("GET", "/xrpc/com.atproto.sync.getRepo") => {
                let Ok(p256_pkcs8) = BASE64.decode(self.identity.p256_private_pkcs8_b64.as_bytes())
                else {
                    return HttpResponse::json(500, &serde_json::json!({"error": "InternalError"}));
                };
                let st = self.state.read().unwrap();
                let recs: Vec<(String, String, String)> = st
                    .posts
                    .iter()
                    .filter(|p| p.visibility == "public")
                    .map(|p| (p.rkey.clone(), p.content.clone(), p.created_at.clone()))
                    .collect();
                let rev = format!("{:x}", unix_now());
                let Ok((_commit_cid, car_bytes)) =
                    export_repo_car(&self.identity.did, &rev, &p256_pkcs8, &recs)
                else {
                    return HttpResponse::json(500, &serde_json::json!({"error": "InternalError"}));
                };
                HttpResponse::text(200, "application/vnd.ipld.car", car_bytes)
            }
            ("POST", "/xrpc/com.atproto.repo.createRecord") => {
                if !self.is_admin(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"error": "AuthMissing"}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => {
                        return HttpResponse::json(
                            400,
                            &serde_json::json!({"error": "InvalidJson"}),
                        );
                    }
                };
                let text = parsed["record"]["text"].as_str().unwrap_or("").to_string();
                match self.create_post(text, None, None, "public".to_string()) {
                    Ok(post) => {
                        let cid = post.cid.clone();
                        let rkey = post.rkey.clone();
                        Self::spawn_outbound_fanout(Arc::clone(self), post);
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "uri": format!("at://{}/app.bsky.feed.post/{rkey}", self.identity.did),
                                "cid": cid
                            }),
                        )
                    }
                    Err(e) => HttpResponse::json(400, &serde_json::json!({"error": e})),
                }
            }
            ("GET", "/xrpc/com.atproto.sync.listRepos") => {
                let st = self.state.read().unwrap();
                let head = st.posts.last().map(|p| p.cid.clone()).unwrap_or_default();
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "repos": [{ "did": self.identity.did, "head": head, "active": true }]
                    }),
                )
            }
            // -- Mastodon Client API subset ------------------------------------
            ("GET", "/api/v1/instance") => {
                let st = self.state.read().unwrap();
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "uri": self.domain,
                        "title": st.theme.title,
                        "short_description": st.theme.tagline,
                        "version": "4.2.0 (compatible; ElektrineSocialPDS 1.0)",
                        "configuration": { "statuses": { "max_characters": st.char_limit } }
                    }),
                )
            }
            ("GET", "/api/v1/timelines/public") | ("GET", "/api/v1/timelines/home") => {
                let st = self.state.read().unwrap();
                let items: Vec<serde_json::Value> = st
                    .posts
                    .iter()
                    .rev()
                    .filter(|p| p.visibility == "public" || self.is_admin(&req))
                    .take(40)
                    .map(|p| {
                        serde_json::json!({
                            "id": p.rkey,
                            "uri": p.id,
                            "created_at": p.created_at,
                            "content": format!("<p>{}</p>", escape_html(&p.content)),
                            "visibility": p.visibility,
                            "account": {
                                "username": self.identity.handle,
                                "acct": format!("{}@{}", self.identity.handle, self.handle_domain),
                                "display_name": st.theme.title
                            }
                        })
                    })
                    .collect();
                HttpResponse::json(200, &serde_json::Value::Array(items))
            }
            ("POST", "/api/v1/statuses") => {
                if !self.is_admin(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"error": "unauthorized"}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => {
                        return HttpResponse::json(
                            400,
                            &serde_json::json!({"error": "invalid_json"}),
                        );
                    }
                };
                let status = parsed["status"].as_str().unwrap_or("").to_string();
                let title = parsed["title"].as_str().map(String::from);
                let link_url = parsed["link_url"].as_str().map(String::from);
                let vis = parsed["visibility"].as_str().unwrap_or("public").to_string();
                match self.create_post(status, title, link_url, vis) {
                    Ok(post) => {
                        let resp_val = serde_json::to_value(&post).unwrap();
                        Self::spawn_outbound_fanout(Arc::clone(self), post);
                        HttpResponse::json(200, &resp_val)
                    }
                    Err(e) => HttpResponse::json(422, &serde_json::json!({"error": e})),
                }
            }
            // -- Admin Theme Studio & Encrypted Export -------------------------
            ("POST", "/api/admin/theme") => {
                if !crate::http::verify_signed_admin_request_now(&self.admin_token, &req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                match ThemeConfig::from_json_slice(&req.body) {
                    Ok(clean) => {
                        let mut st = self.state.write().unwrap();
                        st.theme = clean.clone();
                        let _ = self.store.save_json("state.json", &*st, false);
                        HttpResponse::json(200, &serde_json::json!({"ok": true, "theme": clean}))
                    }
                    Err(_) => HttpResponse::json(400, &serde_json::json!({"ok": false})),
                }
            }
            ("POST", "/api/admin/export") => {
                if !self.is_admin(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let passphrase = parsed["passphrase"].as_str().unwrap_or("");
                let st = self.state.read().unwrap();
                // Never exfiltrate raw ActivityPub RSA / ATProto Ed25519 private keys
                // via the operator-provisioned NODE_API_KEY admin export endpoint; export
                // only public identity metadata and posts/state.
                let public_identity = serde_json::json!({
                    "did": self.identity.did,
                    "rsa_public_pem": self.identity.rsa_public_pem,
                    "ed25519_public_b64": self.identity.ed25519_public_b64,
                });
                let bundle = serde_json::json!({
                    "identity": public_identity,
                    "state": &*st
                });
                let raw = serde_json::to_vec(&bundle).unwrap_or_default();
                match encrypt_export_snapshot(&raw, passphrase) {
                    Ok(snap) => HttpResponse::json(200, &snap),
                    Err(e) => {
                        HttpResponse::json(422, &serde_json::json!({"ok": false, "error": e}))
                    }
                }
            }
            // -- RSS, CSS, Interactive App JS & Custom-Themed IndieWeb UI ------
            ("GET", "/feed.xml") => {
                let st = self.state.read().unwrap();
                let mut items = String::new();
                for p in st.posts.iter().rev().filter(|p| p.visibility == "public").take(30) {
                    items.push_str(&format!(
                        "<item><title>{}</title><link>{}</link><guid>{}</guid><pubDate>{}</pubDate><description>{}</description></item>",
                        escape_html(p.title.as_deref().unwrap_or(&p.rkey)),
                        escape_html(&p.id),
                        escape_html(&p.id),
                        escape_html(&format_http_date(p.created_ts)),
                        escape_html(&p.content)
                    ));
                }
                let xml = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><rss version=\"2.0\"><channel><title>{}</title><link>https://{}</link><description>{}</description>{}</channel></rss>",
                    escape_html(&st.theme.title),
                    escape_html(&self.domain),
                    escape_html(&st.theme.tagline),
                    items
                );
                HttpResponse::text(200, "application/rss+xml; charset=utf-8", xml.into_bytes())
            }
            ("GET", "/theme.css") => {
                let st = self.state.read().unwrap();
                HttpResponse::css(200, st.theme.render_css())
            }
            ("GET", "/") | ("GET", _) if req.path == "/" || req.path == profile_path => {
                let accept = req.header("accept").unwrap_or("").to_ascii_lowercase();
                if accept.contains("application/activity+json")
                    || accept.contains("application/ld+json")
                {
                    let st = self.state.read().unwrap();
                    let actor_uri = format!("https://{}{}", self.domain, actor_path);
                    return HttpResponse::activity_json(
                        200,
                        &serde_json::json!({
                            "@context": [
                                "https://www.w3.org/ns/activitystreams",
                                "https://w3id.org/security/v1"
                            ],
                            "id": actor_uri,
                            "type": "Person",
                            "preferredUsername": self.identity.handle,
                            "name": st.theme.title,
                            "summary": st.theme.tagline,
                            "url": self.profile_url,
                            "inbox": format!("https://{}{}", self.domain, inbox_path),
                            "outbox": format!("https://{}{}", self.domain, outbox_path),
                            "followers": format!("https://{}{}", self.domain, followers_path),
                            "publicKey": {
                                "id": format!("{actor_uri}#main-key"),
                                "owner": actor_uri,
                                "publicKeyPem": self.identity.rsa_public_pem
                            }
                        }),
                    );
                }
                HttpResponse::redirect(302, &self.profile_url)
            }
            _ => HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"})),
        }
    }
}

fn parse_http_signature_params(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in raw.split(',') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let val = v.trim().trim_matches('"').to_string();
            map.insert(k.trim().to_string(), val);
        }
    }
    map
}

fn build_http_signing_string(
    headers_list: &[&str],
    req: &HttpRequest,
    host: &str,
    date: &str,
    digest: &str,
) -> String {
    let target = if req.query.is_empty() {
        req.path.clone()
    } else {
        format!("{}?{}", req.path, req.query)
    };
    headers_list
        .iter()
        .map(|h| match h.to_ascii_lowercase().as_str() {
            "(request-target)" => format!(
                "(request-target): {} {}",
                req.method.to_ascii_lowercase(),
                target
            ),
            "host" => format!("host: {host}"),
            "date" => format!("date: {date}"),
            "digest" => format!("digest: {digest}"),
            other => format!("{other}: {}", req.header(other).unwrap_or("")),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_remote_actor_document_key(
    doc: &serde_json::Value,
    actor_url: &str,
    key_id: &str,
) -> Result<CachedActorKey, String> {
    let Some(doc_id) = doc["id"].as_str() else {
        return Err("remote actor document missing id".to_string());
    };
    if doc_id.trim_end_matches('/') != actor_url.trim_end_matches('/') {
        return Err("remote actor document id does not match keyId actor URI".to_string());
    }
    let Some(pk_id) = doc["publicKey"]["id"].as_str() else {
        return Err("remote actor document missing publicKey.id".to_string());
    };
    if pk_id != key_id {
        return Err("remote actor publicKey.id does not match Signature keyId".to_string());
    }
    let Some(pk_owner) = doc["publicKey"]["owner"].as_str() else {
        return Err("remote actor document missing publicKey.owner".to_string());
    };
    if pk_owner.trim_end_matches('/') != actor_url.trim_end_matches('/') {
        return Err("remote actor publicKey.owner does not match actor URI".to_string());
    }

    if let Some(pem) = doc["publicKey"]["publicKeyPem"].as_str() {
        Ok(CachedActorKey::RsaPem(pem.to_string()))
    } else if let Some(mb) = doc["publicKey"]["publicKeyMultibase"].as_str() {
        let raw = if let Some(rest) = mb.strip_prefix('z') {
            decode_base58btc(rest).map_err(|_| "invalid base58btc publicKeyMultibase".to_string())?
        } else if let Some(rest) = mb.strip_prefix('u') {
            BASE64URL_NOPAD
                .decode(rest.as_bytes())
                .map_err(|_| "invalid base64url publicKeyMultibase".to_string())?
        } else {
            return Err("unsupported publicKeyMultibase prefix".to_string());
        };
        let key_bytes: [u8; 32] = if raw.len() == 34 && raw[0] == 0xed && raw[1] == 0x01 {
            raw[2..34].try_into().unwrap()
        } else if raw.len() == 32 {
            raw.try_into().unwrap()
        } else {
            return Err("unsupported or invalid Ed25519 multibase key length".to_string());
        };
        VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| "invalid Ed25519 key in publicKeyMultibase".to_string())?;
        Ok(CachedActorKey::Ed25519B64Url(
            BASE64URL_NOPAD.encode(&key_bytes),
        ))
    } else {
        Err("remote actor has no supported publicKey".to_string())
    }
}

fn extract_host_from_https(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("https://")?;
    let host_port = rest.split('/').next()?;
    let host = host_port
        .split(':')
        .next()?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

fn sanitize_handle(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    if clean.is_empty() {
        "me".to_string()
    } else {
        clean
    }
}

fn format_rfc7468_spki_pem(raw_pem: &str) -> String {
    let b64: String = raw_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let wrapped = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN PUBLIC KEY-----\n{wrapped}\n-----END PUBLIC KEY-----\n")
}

fn decode_rsa_public_pem(pem: &str) -> Result<RsaPublicKey, String> {
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(|l| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    let der = BASE64
        .decode(b64.as_bytes())
        .map_err(|_| "invalid RSA PEM base64".to_string())?;
    RsaPublicKey::from_public_key_der(&der).map_err(|e| format!("invalid RSA SPKI DER: {e}"))
}

pub async fn run_server(listen: SocketAddr) -> Result<(), String> {
    let runtime = Arc::new(SocialPdsRuntime::from_env()?);
    serve(listen, move |req| {
        let rt = Arc::clone(&runtime);
        async move { rt.handle(req).await }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pds() -> Arc<SocialPdsRuntime> {
        let dir = std::env::temp_dir().join(format!("pds-test-{}", uuid::Uuid::new_v4()));
        let store = SealedStoreConfig {
            retention: RetentionMode::RamOnly,
            state_root: dir,
        };
        Arc::new(
            SocialPdsRuntime::new(
                "social.alice.org".into(),
                "alice.org".into(),
                "alice".into(),
                "pds-admin-token".into(),
                5000,
                true,
                store,
                None,
            )
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn dual_protocol_post_serves_rfc3339_rsa_pem_and_real_carv1_repo() {
        let pds = test_pds();
        let post = pds
            .create_post(
                "Hello fediverse & bluesky!".into(),
                None,
                None,
                "public".into(),
            )
            .unwrap();
        assert!(post.cid.starts_with("bafyrei"));
        assert!(post.created_at.contains('T') && post.created_at.ends_with('Z'));

        let actor = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/users/alice".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(actor.status, 200);
        let actor_json: serde_json::Value = serde_json::from_slice(&actor.body).unwrap();
        assert!(
            actor_json["publicKey"]["publicKeyPem"]
                .as_str()
                .unwrap()
                .contains("BEGIN PUBLIC KEY")
        );

        let did_doc = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/.well-known/did.json".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(did_doc.status, 200);
        let did_json: serde_json::Value = serde_json::from_slice(&did_doc.body).unwrap();
        let multikey = did_json["verificationMethod"][0]["publicKeyMultibase"]
            .as_str()
            .unwrap();
        assert!(
            multikey.starts_with("zDna"),
            "did.json #atproto key must be a P-256 multikey (zDna...), got {multikey}"
        );

        let car_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.sync.getRepo".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(car_resp.status, 200);
        assert_eq!(car_resp.content_type, "application/vnd.ipld.car");
        assert!(car_resp.body.len() > 100);
    }

    #[tokio::test]
    async fn activitypub_inbox_verifies_rsa_sha256_rfc7231_date_digest_and_replay() {
        let pds = test_pds();
        let (remote_sk, remote_pem) = generate_rsa_2048_spki_keypair().unwrap();
        let key_id = "https://remote.example/users/bob#main-key";
        pds.state
            .write()
            .unwrap()
            .cached_actor_keys
            .insert(key_id.to_string(), CachedActorKey::RsaPem(remote_pem));

        let body = br#"{"type":"Follow","actor":"https://remote.example/users/bob","object":"https://social.alice.org/users/alice"}"#.to_vec();
        let digest = format!("SHA-256={}", BASE64.encode(&Sha256::digest(&body)));
        let date = format_http_date(unix_now());
        let host = "social.alice.org";
        let signing_str = format!(
            "(request-target): post /users/alice/inbox\nhost: {host}\ndate: {date}\ndigest: {digest}"
        );
        let signer = RsaSigningKey::<Sha256>::new(remote_sk);
        let sig = BASE64.encode(&signer.sign(signing_str.as_bytes()).to_bytes());
        let sig_hdr = format!(
            "keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig}\""
        );

        let mut headers = HashMap::new();
        headers.insert("host".into(), host.into());
        headers.insert("date".into(), date);
        headers.insert("digest".into(), digest);
        headers.insert("signature".into(), sig_hdr);

        let req = HttpRequest {
            method: "POST".into(),
            path: "/users/alice/inbox".into(),
            query: String::new(),
            headers,
            body,
        };
        assert_eq!(pds.handle(req.clone()).await.status, 202);
        assert_eq!(pds.state.read().unwrap().followers.len(), 1);
        // Replay rejected.
        assert_eq!(pds.handle(req).await.status, 401);
    }

    #[test]
    fn outbound_activitypub_signing_produces_verifiable_rsa_sha256_signature() {
        let pds = test_pds();
        let post = pds
            .create_post("Federated outbound note".into(), None, None, "public".into())
            .unwrap();
        let activity = pds.build_create_activity(&post);
        let body = serde_json::to_vec(&activity).unwrap();
        let headers = pds
            .sign_outbound_activity_headers("https://mastodon.social/inbox", &body)
            .unwrap();
        let date_val = headers.iter().find(|(k, _)| k == "Date").unwrap().1.clone();
        assert!(parse_http_date(&date_val).is_some());
        let sig_val = headers.iter().find(|(k, _)| k == "Signature").unwrap().1.clone();
        assert!(sig_val.contains("algorithm=\"rsa-sha256\""));
    }

    #[tokio::test]
    async fn browser_visits_redirect_to_profile_url_while_activitypub_gets_actor_json() {
        let pds = test_pds();
        let browser = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/".into(),
                query: String::new(),
                headers: HashMap::from([("accept".into(), "text/html".into())]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(browser.status, 302);
        let loc = browser
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str());
        assert_eq!(loc, Some("https://elektrine.com/@alice"));

        let fedi = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/@alice".into(),
                query: String::new(),
                headers: HashMap::from([(
                    "accept".into(),
                    "application/activity+json".into(),
                )]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(fedi.status, 200);
        let json: serde_json::Value = serde_json::from_slice(&fedi.body).unwrap();
        assert_eq!(json["type"].as_str(), Some("Person"));
        assert_eq!(json["url"].as_str(), Some("https://elektrine.com/@alice"));
    }

    #[tokio::test]
    async fn h10_enforces_host_match_actor_doc_fields_multibase_and_fail_closed_replay() {
        let pds = test_pds();
        assert_eq!(
            extract_host_from_https("https://Blocked.Example./users/bob#main-key").as_deref(),
            Some("blocked.example")
        );

        // Actor document validation must fail closed when id / publicKey.id / publicKey.owner missing or mismatched.
        let actor_url = "https://remote.example/users/bob";
        let key_id = "https://remote.example/users/bob#main-key";
        let sk = SigningKey::from_bytes(&[23u8; 32]);
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(sk.verifying_key().as_bytes());
        let mb = format!("z{}", crate::atproto::encode_base58btc(&mc));

        let missing_owner = serde_json::json!({
            "id": actor_url,
            "publicKey": { "id": key_id, "publicKeyMultibase": mb }
        });
        assert!(parse_remote_actor_document_key(&missing_owner, actor_url, key_id).is_err());

        let wrong_owner = serde_json::json!({
            "id": actor_url,
            "publicKey": {
                "id": key_id,
                "owner": "https://other.example/users/mallory",
                "publicKeyMultibase": mb
            }
        });
        assert!(parse_remote_actor_document_key(&wrong_owner, actor_url, key_id).is_err());

        let bad_prefix = serde_json::json!({
            "id": actor_url,
            "publicKey": {
                "id": key_id,
                "owner": actor_url,
                "publicKeyMultibase": "fdeadbeef"
            }
        });
        assert!(parse_remote_actor_document_key(&bad_prefix, actor_url, key_id).is_err());

        let valid_doc = serde_json::json!({
            "id": actor_url,
            "publicKey": {
                "id": key_id,
                "owner": actor_url,
                "publicKeyMultibase": mb
            }
        });
        let parsed_key = parse_remote_actor_document_key(&valid_doc, actor_url, key_id).unwrap();
        match parsed_key {
            CachedActorKey::Ed25519B64Url(b64) => {
                assert_eq!(b64, BASE64URL_NOPAD.encode(sk.verifying_key().as_bytes()));
            }
            _ => panic!("expected Ed25519B64Url"),
        }

        // Host header mismatch rejected.
        let (remote_sk, remote_pem) = generate_rsa_2048_spki_keypair().unwrap();
        pds.state
            .write()
            .unwrap()
            .cached_actor_keys
            .insert(key_id.to_string(), CachedActorKey::RsaPem(remote_pem));

        let body = br#"{"type":"Follow","actor":"https://remote.example/users/bob","object":"https://social.alice.org/users/alice"}"#.to_vec();
        let digest = format!("SHA-256={}", BASE64.encode(&Sha256::digest(&body)));
        let date = format_http_date(unix_now());
        let signer = RsaSigningKey::<Sha256>::new(remote_sk);

        let wrong_host = "other.victim.org";
        let signing_wrong = format!(
            "(request-target): post /users/alice/inbox\nhost: {wrong_host}\ndate: {date}\ndigest: {digest}"
        );
        let sig_wrong = BASE64.encode(&signer.sign(signing_wrong.as_bytes()).to_bytes());
        let wrong_req = HttpRequest {
            method: "POST".into(),
            path: "/users/alice/inbox".into(),
            query: String::new(),
            headers: HashMap::from([
                ("host".into(), wrong_host.into()),
                ("date".into(), date.clone()),
                ("digest".into(), digest.clone()),
                (
                    "signature".into(),
                    format!(
                        "keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig_wrong}\""
                    ),
                ),
            ]),
            body: body.clone(),
        };
        assert_eq!(pds.handle(wrong_req).await.status, 401);

        // Saturated replay cache fails closed with 429.
        let now_u = unix_now();
        {
            let mut cache = pds.replay_cache.write().unwrap();
            for i in 0..MAX_REPLAY_KEYS {
                cache.insert(format!("fill-{i}"), now_u);
            }
        }
        let good_host = "social.alice.org";
        let signing_ok = format!(
            "(request-target): post /users/alice/inbox\nhost: {good_host}\ndate: {date}\ndigest: {digest}"
        );
        let sig_ok = BASE64.encode(&signer.sign(signing_ok.as_bytes()).to_bytes());
        let sat_req = HttpRequest {
            method: "POST".into(),
            path: "/users/alice/inbox".into(),
            query: String::new(),
            headers: HashMap::from([
                ("host".into(), good_host.into()),
                ("date".into(), date),
                ("digest".into(), digest),
                (
                    "signature".into(),
                    format!(
                        "keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig_ok}\""
                    ),
                ),
            ]),
            body,
        };
        assert_eq!(pds.handle(sat_req).await.status, 429);
    }
}
