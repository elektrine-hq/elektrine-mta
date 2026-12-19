//! Sovereign Dual-Protocol Social Node (`social_pds`):
//! - ActivityPub Actor/Inbox/Outbox/Followers with real RSA-2048 `publicKeyPem`
//!   + `rsa-sha256` HTTP Signatures, remote actor key resolution & caching,
//!     RFC 7231 `Date` freshness (±300s), raw-body SHA-256 `Digest`, replay cache,
//!     and defederation blocklist.
//! - Bluesky ATProto PDS with real DAG-CBOR + CIDv1 (`bafyrei...`) + signed
//!   CARv1 repository export (`com.atproto.sync.getRepo`) + `requestCrawl` ping.
//! - Mastodon Client API (`/api/v1/*`) + clean interactive IndieWeb frontend.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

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
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio::time::timeout;

use crate::atproto::{
    build_mst_tree, cid_to_string, cid_v1_raw, decode_base58btc, encode_bsky_post_record,
    encode_car_v1, encode_subscribe_repos_commit_frame_from_car, generate_p256_keypair,
    generate_tid, sign_atproto_commit,
};
use crate::http::{HttpRequest, HttpResponse, serve_with_ws};
use crate::ssrf::{parse_https_url, safe_https_get_same_host, safe_https_post};
use crate::storage::{RetentionMode, SealedStoreConfig, encrypt_export_snapshot};
use crate::theme::{ThemeConfig, escape_html};
use crate::timefmt::{format_http_date, format_rfc3339, parse_http_date, unix_now};
use crate::ws::{
    WsMessage, WsReader, send_upgrade_response, write_ws_binary_to, write_ws_close_to,
    write_ws_ping_to, write_ws_pong_to,
};

const MAX_REPLAY_KEYS: usize = 4096;
const MAX_CLOCK_SKEW_SECS: i64 = 300;
const MAX_NOTIFICATIONS: usize = 200;
const MAX_FIREHOSE_RING: usize = 256;
const MAX_BLOB_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTAL_BLOB_BYTES: usize = 16 * 1024 * 1024;
const MAX_PERSISTED_BLOB_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostAttachment {
    pub url: String,
    #[serde(default = "default_media_type")]
    pub media_type: String,
    #[serde(default)]
    pub alt: String,
}

fn default_media_type() -> String {
    "image/jpeg".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeNotification {
    pub id: String,
    pub kind: String,
    pub actor: String,
    pub object_id: Option<String>,
    pub content: Option<String>,
    pub created_at: String,
    pub created_ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberAccount {
    pub handle: String,
    pub did: String,
    pub display_name: String,
    #[serde(default)]
    pub bio: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    pub rsa_private_pkcs8_b64: String,
    pub rsa_public_pem: String,
    pub p256_private_pkcs8_b64: String,
    pub p256_public_multibase: String,
    #[serde(default)]
    pub followers: BTreeSet<String>,
    #[serde(default)]
    pub following: BTreeSet<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialPost {
    pub id: String,
    pub rkey: String,
    pub cid: String,
    pub author_handle: String,
    #[serde(default)]
    pub author_username: Option<String>,
    pub content: String,
    pub title: Option<String>,
    pub link_url: Option<String>,
    pub visibility: String,
    pub created_at: String,
    pub created_ts: u64,
    #[serde(default)]
    pub edited_at: Option<String>,
    #[serde(default)]
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub attachments: Vec<PostAttachment>,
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
pub struct CachedRepoHead {
    pub rev: String,
    pub commit_cid: String,
    pub commit_cid_b64: String,
    pub commit_cbor_b64: String,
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
    #[serde(default)]
    pub cached_actor_inboxes: HashMap<String, (String, Option<String>)>,
    #[serde(default)]
    pub following: BTreeSet<String>,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub banner_url: Option<String>,
    #[serde(default)]
    pub notifications: Vec<NodeNotification>,
    #[serde(default)]
    pub firehose_seq: u64,
    #[serde(default)]
    pub last_rev: Option<String>,
    #[serde(default)]
    pub repo_heads: BTreeMap<String, CachedRepoHead>,
    #[serde(default)]
    pub members: BTreeMap<String, MemberAccount>,
}

pub struct SocialPdsRuntime {
    pub domain: String,
    pub handle_domain: String,
    pub profile_url: String,
    pub admin_token: String,
    pub atproto_relay_url: Option<String>,
    pub retention: RetentionMode,
    pub sev_snp_attested: bool,
    pub started_at: u64,
    pub store: SealedStoreConfig,
    pub identity: SocialIdentity,
    pub state: RwLock<SocialPersistedState>,
    pub replay_cache: RwLock<HashMap<String, u64>>,
    pub blobs: RwLock<HashMap<String, (String, Vec<u8>)>>,
    pub firehose_ring: RwLock<VecDeque<(u64, Vec<u8>)>>,
    pub firehose_tx: broadcast::Sender<(u64, Vec<u8>)>,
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
        let env_theme = ThemeConfig::from_env();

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
        let identity = if retention == RetentionMode::SealedNvme
            && let Some(mut saved) = store.load_json::<SocialIdentity>("identity.json")
        {
            if saved.p256_private_pkcs8_b64.is_empty() || saved.p256_public_multibase.is_empty() {
                let (p256_pkcs8, p256_multibase) = generate_p256_keypair()?;
                saved.p256_private_pkcs8_b64 = BASE64.encode(&p256_pkcs8);
                saved.p256_public_multibase = p256_multibase;
                let _ = store.save_json("identity.json", &saved, true);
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

        let persisted = if retention == RetentionMode::SealedNvme {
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
                blocked_domains: parse_env_blocked_domains("SOCIAL_PDS_BLOCKED_DOMAINS"),
                followers: BTreeSet::new(),
                posts: Vec::new(),
                cached_actor_keys: HashMap::new(),
                cached_actor_inboxes: HashMap::new(),
                following: BTreeSet::new(),
                avatar_url: None,
                banner_url: None,
                notifications: Vec::new(),
                firehose_seq: 0,
                last_rev: None,
                repo_heads: BTreeMap::new(),
                members: BTreeMap::new(),
            }
        });

        let persisted_blobs = if retention == RetentionMode::SealedNvme {
            store.load_blobs()
        } else {
            HashMap::new()
        };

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

        let (firehose_tx, _) = broadcast::channel(256);

        Ok(Self {
            domain,
            handle_domain,
            profile_url,
            admin_token,
            atproto_relay_url,
            retention,
            sev_snp_attested,
            started_at: unix_now(),
            store,
            identity,
            state: RwLock::new(persisted),
            replay_cache: RwLock::new(HashMap::new()),
            blobs: RwLock::new(persisted_blobs),
            firehose_ring: RwLock::new(VecDeque::new()),
            firehose_tx,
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
        self.rsa_signing_key_for(&self.identity.handle)
    }

    pub fn rsa_signing_key_for(&self, username: &str) -> Result<RsaPrivateKey, String> {
        let b64 = if username == self.identity.handle {
            self.identity.rsa_private_pkcs8_b64.clone()
        } else {
            let st = self.state.read().unwrap();
            let member = st
                .members
                .get(username)
                .ok_or_else(|| "member_not_found".to_string())?;
            member.rsa_private_pkcs8_b64.clone()
        };
        let der = BASE64
            .decode(b64.as_bytes())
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

    pub fn is_admin_authorized(&self, req: &HttpRequest) -> bool {
        crate::http::verify_signed_admin_request_now(&self.admin_token, req)
    }

    /// Authorizes external client-protocol endpoints (`/api/v1/statuses`,
    /// `/xrpc/com.atproto.repo.*`): if ANY `X-Elektrine-*` HMAC header is present,
    /// strictly requires HMAC + freshness + replay verification (never downgrading to
    /// bare Bearer on failed signature/replay); otherwise permits standard Bearer auth.
    pub fn is_client_or_signed_admin(&self, req: &HttpRequest) -> bool {
        if req.header("x-elektrine-signature").is_some()
            || req.header("x-elektrine-timestamp").is_some()
            || req.header("x-elektrine-nonce").is_some()
        {
            crate::http::verify_signed_admin_request_now(&self.admin_token, req)
        } else {
            self.is_admin(req)
        }
    }

    pub fn create_post(
        &self,
        content: String,
        title: Option<String>,
        link_url: Option<String>,
        visibility: String,
    ) -> Result<SocialPost, String> {
        self.create_post_full(content, title, link_url, visibility, None, Vec::new())
    }

    pub fn create_post_full(
        &self,
        content: String,
        title: Option<String>,
        link_url: Option<String>,
        visibility: String,
        in_reply_to: Option<String>,
        attachments: Vec<PostAttachment>,
    ) -> Result<SocialPost, String> {
        self.create_post_as(None, content, title, link_url, visibility, in_reply_to, attachments)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_post_as(
        &self,
        author_username: Option<&str>,
        content: String,
        title: Option<String>,
        link_url: Option<String>,
        visibility: String,
        in_reply_to: Option<String>,
        attachments: Vec<PostAttachment>,
    ) -> Result<SocialPost, String> {
        let mut st = self.state.write().unwrap();
        let trimmed = content.trim();
        let clean_attachments = sanitize_attachments(attachments);
        if trimmed.is_empty() && clean_attachments.is_empty() {
            return Err("content cannot be empty".to_string());
        }
        if trimmed.chars().count() > st.char_limit {
            return Err(format!("content exceeds {} char limit", st.char_limit));
        }

        let resolved_username = match author_username.map(sanitize_handle) {
            Some(ref h) if !h.is_empty() && h != &self.identity.handle => {
                if !st.members.contains_key(h) {
                    return Err("member_not_found".to_string());
                }
                h.clone()
            }
            _ => self.identity.handle.clone(),
        };

        let now = unix_now();
        let created_at = format_rfc3339(now);
        let (cid_bytes, _) = encode_bsky_post_record(trimmed, &created_at);
        let cid = cid_to_string(&cid_bytes);
        let rkey = generate_tid();
        let post = SocialPost {
            id: format!("https://{}/posts/{}", self.domain, uuid::Uuid::new_v4()),
            rkey: rkey.clone(),
            cid,
            author_handle: format!("@{}@{}", resolved_username, self.handle_domain),
            author_username: Some(resolved_username.clone()),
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
            created_at: created_at.clone(),
            created_ts: now,
            edited_at: None,
            in_reply_to: in_reply_to
                .map(|u| u.trim().to_string())
                .filter(|u| u.starts_with("https://") && u.len() <= 1024),
            attachments: clean_attachments,
        };
        st.posts.push(post.clone());
        let is_public = post.visibility == "public";
        let _ = self.store.save_json("state.json", &*st, false);
        drop(st);
        if is_public {
            self.emit_firehose_commit_for(
                &resolved_username,
                "create",
                &rkey,
                Some(&cid_bytes),
                &created_at,
            );
        }
        Ok(post)
    }

    pub fn add_member(
        &self,
        raw_handle: &str,
        display_name: Option<String>,
        bio: Option<String>,
        avatar_url: Option<String>,
    ) -> Result<MemberAccount, String> {
        let handle = sanitize_handle(raw_handle);
        if handle.is_empty() || handle == self.identity.handle {
            return Err("invalid_or_reserved_handle".to_string());
        }
        {
            let st = self.state.read().unwrap();
            if let Some(existing) = st.members.get(&handle) {
                return Ok(existing.clone());
            }
            if st.members.len() >= 100 {
                return Err("member_limit_reached".to_string());
            }
        }
        let (rsa_sk, raw_rsa_pub_pem) = generate_rsa_2048_spki_keypair()
            .map_err(|e| format!("RSA-2048 keygen failed: {e}"))?;
        let rsa_pub_pem = format_rfc7468_spki_pem(&raw_rsa_pub_pem);
        let pkcs8_der = rsa_sk
            .to_pkcs8_der()
            .map_err(|e| format!("RSA PKCS#8 encode failed: {e}"))?;
        let (p256_pkcs8, p256_multibase) = generate_p256_keypair()?;

        let member = MemberAccount {
            handle: handle.clone(),
            did: format!("did:web:{}:users:{}", self.handle_domain, handle),
            display_name: display_name
                .map(|s| s.trim().chars().take(80).collect::<String>())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| handle.clone()),
            bio: bio
                .map(|s| s.trim().chars().take(240).collect::<String>())
                .unwrap_or_default(),
            avatar_url: avatar_url
                .map(|s| s.trim().to_string())
                .filter(|s| s.starts_with("https://") && s.len() <= 1024),
            rsa_private_pkcs8_b64: BASE64.encode(pkcs8_der.as_bytes()),
            rsa_public_pem: rsa_pub_pem,
            p256_private_pkcs8_b64: BASE64.encode(&p256_pkcs8),
            p256_public_multibase: p256_multibase,
            followers: BTreeSet::new(),
            following: BTreeSet::new(),
            created_at: format_rfc3339(unix_now()),
        };

        let mut st = self.state.write().unwrap();
        st.members.insert(handle, member.clone());
        let _ = self.store.save_json("state.json", &*st, false);
        Ok(member)
    }

    pub fn remove_member(&self, raw_handle: &str) -> Result<(), String> {
        let handle = sanitize_handle(raw_handle);
        let mut st = self.state.write().unwrap();
        if st.members.remove(&handle).is_none() {
            return Err("member_not_found".to_string());
        }
        let _ = self.store.save_json("state.json", &*st, false);
        Ok(())
    }

    fn post_author_username<'a>(&'a self, post: &'a SocialPost) -> &'a str {
        post.author_username
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.identity.handle)
    }

    /// Resolves `(username, did, handle_fqdn, p256_pkcs8_b64)` for either the
    /// root owner or a registered member matching `repo_or_did` (DID, handle,
    /// `<handle>.<handle_domain>`, or empty -> root owner).
    fn resolve_repo_target(
        &self,
        st: &SocialPersistedState,
        repo_or_did: &str,
    ) -> Option<(String, String, String, String)> {
        let q = repo_or_did.trim();
        if q.is_empty()
            || q == self.identity.did
            || q.eq_ignore_ascii_case(&self.handle_domain)
            || q.eq_ignore_ascii_case(&self.domain)
            || q.eq_ignore_ascii_case(&self.identity.handle)
        {
            return Some((
                self.identity.handle.clone(),
                self.identity.did.clone(),
                self.handle_domain.clone(),
                self.identity.p256_private_pkcs8_b64.clone(),
            ));
        }
        st.members
            .values()
            .find(|m| {
                m.did == q
                    || m.handle.eq_ignore_ascii_case(q)
                    || format!("{}.{}", m.handle, self.handle_domain).eq_ignore_ascii_case(q)
            })
            .map(|m| {
                (
                    m.handle.clone(),
                    m.did.clone(),
                    format!("{}.{}", m.handle, self.handle_domain),
                    m.p256_private_pkcs8_b64.clone(),
                )
            })
    }

    fn collect_repo_records(
        &self,
        st: &SocialPersistedState,
        username: &str,
    ) -> Vec<(String, String, String)> {
        st.posts
            .iter()
            .filter(|p| p.visibility == "public" && self.post_author_username(p) == username)
            .map(|p| (p.rkey.clone(), p.content.clone(), p.created_at.clone()))
            .collect()
    }

    /// Returns the deterministic cached `CachedRepoHead` for `(username, did)` (creating
    /// and persisting an initial signed commit once if none exists yet) so `listRepos`,
    /// `getRepo`, `getRepoStatus`, `getLatestCommit`, and `subscribeRepos` always agree.
    fn ensure_repo_head(
        &self,
        username: &str,
        did: &str,
        p256_b64: &str,
    ) -> Result<CachedRepoHead, String> {
        {
            let st = self.state.read().unwrap();
            if let Some(head) = st.repo_heads.get(did) {
                return Ok(head.clone());
            }
        }
        let p256_pkcs8 = BASE64
            .decode(p256_b64.as_bytes())
            .map_err(|_| "corrupt P-256 signing key".to_string())?;
        let mut st = self.state.write().unwrap();
        if let Some(head) = st.repo_heads.get(did) {
            return Ok(head.clone());
        }
        let recs = self.collect_repo_records(&st, username);
        let (mst_root_cid, _mst_blocks, _rec_blocks) = build_mst_tree(&recs);
        let rev = generate_tid();
        let (commit_cid_bytes, signed_commit) =
            sign_atproto_commit(did, &rev, &mst_root_cid, &p256_pkcs8)?;
        let head = CachedRepoHead {
            rev,
            commit_cid: cid_to_string(&commit_cid_bytes),
            commit_cid_b64: BASE64.encode(&commit_cid_bytes),
            commit_cbor_b64: BASE64.encode(&signed_commit),
        };
        st.repo_heads.insert(did.to_string(), head.clone());
        let _ = self.store.save_json("state.json", &*st, false);
        Ok(head)
    }

    fn export_cached_repo_car(
        &self,
        username: &str,
        did: &str,
        p256_b64: &str,
    ) -> Result<(CachedRepoHead, Vec<u8>), String> {
        let head = self.ensure_repo_head(username, did, p256_b64)?;
        let commit_cid_bytes = BASE64
            .decode(head.commit_cid_b64.as_bytes())
            .map_err(|_| "corrupt commit cid".to_string())?;
        let signed_commit = BASE64
            .decode(head.commit_cbor_b64.as_bytes())
            .map_err(|_| "corrupt commit cbor".to_string())?;
        let recs = {
            let st = self.state.read().unwrap();
            self.collect_repo_records(&st, username)
        };
        let (_mst_root, mst_blocks, record_blocks) = build_mst_tree(&recs);
        let car = encode_car_v1(&commit_cid_bytes, &signed_commit, &mst_blocks, &record_blocks);
        Ok((head, car))
    }

    fn emit_firehose_commit_for(
        &self,
        username: &str,
        action: &str,
        rkey: &str,
        record_cid: Option<&[u8]>,
        time_rfc3339: &str,
    ) {
        let (did, p256_b64) = if username == self.identity.handle {
            (self.identity.did.clone(), self.identity.p256_private_pkcs8_b64.clone())
        } else {
            let st = self.state.read().unwrap();
            let Some(m) = st.members.get(username) else {
                return;
            };
            (m.did.clone(), m.p256_private_pkcs8_b64.clone())
        };
        let Ok(p256_pkcs8) = BASE64.decode(p256_b64.as_bytes()) else {
            return;
        };
        let (seq, rev, since, commit_cid_bytes, car_bytes) = {
            let mut st = self.state.write().unwrap();
            st.firehose_seq = st.firehose_seq.saturating_add(1);
            let seq = st.firehose_seq;
            let rev = generate_tid();
            let since = st.repo_heads.get(&did).map(|h| h.rev.clone());
            let recs = self.collect_repo_records(&st, username);
            let (mst_root_cid, mst_blocks, record_blocks) = build_mst_tree(&recs);
            let Ok((commit_cid_bytes, signed_commit)) =
                sign_atproto_commit(&did, &rev, &mst_root_cid, &p256_pkcs8)
            else {
                return;
            };
            let car_bytes =
                encode_car_v1(&commit_cid_bytes, &signed_commit, &mst_blocks, &record_blocks);
            let head = CachedRepoHead {
                rev: rev.clone(),
                commit_cid: cid_to_string(&commit_cid_bytes),
                commit_cid_b64: BASE64.encode(&commit_cid_bytes),
                commit_cbor_b64: BASE64.encode(&signed_commit),
            };
            st.repo_heads.insert(did.clone(), head);
            if did == self.identity.did {
                st.last_rev = Some(rev.clone());
            }
            let _ = self.store.save_json("state.json", &*st, false);
            (seq, rev, since, commit_cid_bytes, car_bytes)
        };

        let frame = encode_subscribe_repos_commit_frame_from_car(
            seq,
            &did,
            &rev,
            since.as_deref(),
            action,
            rkey,
            record_cid,
            &commit_cid_bytes,
            car_bytes,
            time_rfc3339,
        );
        {
            let mut ring = self.firehose_ring.write().unwrap();
            ring.push_back((seq, frame.clone()));
            while ring.len() > MAX_FIREHOSE_RING {
                ring.pop_front();
            }
        }
        let _ = self.firehose_tx.send((seq, frame));
    }

    pub fn update_post(
        &self,
        rkey_or_id: &str,
        content: String,
        attachments: Option<Vec<PostAttachment>>,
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
        let edited_at = format_rfc3339(now);
        let Some(post) = st
            .posts
            .iter_mut()
            .find(|p| p.rkey == rkey_or_id || p.id == rkey_or_id)
        else {
            return Err("post_not_found".to_string());
        };
        post.content = trimmed.to_string();
        post.edited_at = Some(edited_at.clone());
        if let Some(atts) = attachments {
            post.attachments = sanitize_attachments(atts);
        }
        let (cid_bytes, _) = encode_bsky_post_record(&post.content, &post.created_at);
        post.cid = cid_to_string(&cid_bytes);
        let updated = post.clone();
        let _ = self.store.save_json("state.json", &*st, false);
        drop(st);
        if updated.visibility == "public" {
            let author = self.post_author_username(&updated).to_string();
            self.emit_firehose_commit_for(&author, "update", &updated.rkey, Some(&cid_bytes), &edited_at);
        }
        Ok(updated)
    }

    pub fn delete_post(&self, rkey_or_id: &str) -> Result<SocialPost, String> {
        let mut st = self.state.write().unwrap();
        let Some(idx) = st
            .posts
            .iter()
            .position(|p| p.rkey == rkey_or_id || p.id == rkey_or_id)
        else {
            return Err("post_not_found".to_string());
        };
        let removed = st.posts.remove(idx);
        let _ = self.store.save_json("state.json", &*st, false);
        drop(st);
        if removed.visibility == "public" {
            let author = self.post_author_username(&removed).to_string();
            self.emit_firehose_commit_for(
                &author,
                "delete",
                &removed.rkey,
                None,
                &format_rfc3339(unix_now()),
            );
        }
        Ok(removed)
    }

    pub async fn handle_ws(self: Arc<Self>, req: HttpRequest, mut stream: TcpStream) {
        if req.path != "/xrpc/com.atproto.sync.subscribeRepos" {
            return;
        }
        let Some(ws_key) = req.header("sec-websocket-key") else {
            return;
        };
        if send_upgrade_response(&mut stream, ws_key, None).await.is_err() {
            return;
        }

        let (read_half, mut write_half) = stream.into_split();
        let mut reader = WsReader::new(read_half);
        let write_timeout = Duration::from_secs(15);

        // Subscribe before replaying ring so no commits are missed between replay and live stream.
        let mut rx = self.firehose_tx.subscribe();
        let mut last_sent: u64 = 0;

        if let Some(cursor) = req.query_param("cursor").and_then(|c| c.parse::<u64>().ok()) {
            let backlog: Vec<(u64, Vec<u8>)> = {
                let ring = self.firehose_ring.read().unwrap();
                ring.iter()
                    .filter(|(seq, _)| *seq > cursor)
                    .cloned()
                    .collect()
            };
            for (seq, frame) in backlog {
                if !matches!(
                    timeout(write_timeout, write_ws_binary_to(&mut write_half, &frame)).await,
                    Ok(Ok(()))
                ) {
                    return;
                }
                last_sent = seq;
            }
        }

        let mut ping_interval = tokio::time::interval(Duration::from_secs(30));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_interval.tick().await;
        let mut awaiting_pong = false;

        loop {
            tokio::select! {
                incoming = reader.read_message() => {
                    match incoming {
                        Ok(WsMessage::Ping(p)) => {
                            awaiting_pong = false;
                            if !matches!(timeout(write_timeout, write_ws_pong_to(&mut write_half, &p)).await, Ok(Ok(()))) {
                                break;
                            }
                        }
                        Ok(WsMessage::Pong(_)) | Ok(WsMessage::Text(_)) | Ok(WsMessage::Binary(_)) => {
                            awaiting_pong = false;
                        }
                        Ok(WsMessage::Close) | Err(_) => break,
                    }
                }
                _ = ping_interval.tick() => {
                    if awaiting_pong {
                        let _ = timeout(write_timeout, write_ws_close_to(&mut write_half)).await;
                        break;
                    }
                    if !matches!(timeout(write_timeout, write_ws_ping_to(&mut write_half, b"keepalive")).await, Ok(Ok(()))) {
                        break;
                    }
                    awaiting_pong = true;
                }
                evt = rx.recv() => {
                    match evt {
                        Ok((seq, frame)) => {
                            if seq <= last_sent {
                                continue;
                            }
                            if !matches!(timeout(write_timeout, write_ws_binary_to(&mut write_half, &frame)).await, Ok(Ok(()))) {
                                break;
                            }
                            last_sent = seq;
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
            }
        }
    }

    pub fn build_note_object(&self, post: &SocialPost) -> serde_json::Value {
        let username = self.post_author_username(post);
        let actor_uri = format!("https://{}/users/{}", self.domain, username);
        let mut note = serde_json::json!({
            "id": post.id,
            "type": "Note",
            "attributedTo": actor_uri,
            "content": format!("<p>{}</p>", escape_html(&post.content)),
            "published": post.created_at,
            "to": ["https://www.w3.org/ns/activitystreams#Public"]
        });
        if let Some(obj) = note.as_object_mut() {
            if let Some(edited) = &post.edited_at {
                obj.insert("updated".to_string(), serde_json::Value::String(edited.clone()));
            }
            if let Some(reply_to) = &post.in_reply_to {
                obj.insert("inReplyTo".to_string(), serde_json::Value::String(reply_to.clone()));
            }
            if !post.attachments.is_empty() {
                let atts: Vec<serde_json::Value> = post
                    .attachments
                    .iter()
                    .map(|a| {
                        serde_json::json!({
                            "type": "Document",
                            "mediaType": a.media_type,
                            "url": a.url,
                            "name": a.alt
                        })
                    })
                    .collect();
                obj.insert("attachment".to_string(), serde_json::Value::Array(atts));
            }
        }
        note
    }

    pub fn build_create_activity(&self, post: &SocialPost) -> serde_json::Value {
        let username = self.post_author_username(post);
        let actor_uri = format!("https://{}/users/{}", self.domain, username);
        serde_json::json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": format!("{}/activity", post.id),
            "type": "Create",
            "actor": actor_uri,
            "published": post.created_at,
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "cc": [format!("{actor_uri}/followers")],
            "object": self.build_note_object(post)
        })
    }

    pub fn build_update_activity(&self, post: &SocialPost) -> serde_json::Value {
        let username = self.post_author_username(post);
        let actor_uri = format!("https://{}/users/{}", self.domain, username);
        serde_json::json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": format!("{}/update/{}", post.id, unix_now()),
            "type": "Update",
            "actor": actor_uri,
            "published": post.edited_at.clone().unwrap_or_else(|| format_rfc3339(unix_now())),
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "cc": [format!("{actor_uri}/followers")],
            "object": self.build_note_object(post)
        })
    }

    pub fn build_delete_activity(&self, post: &SocialPost) -> serde_json::Value {
        let username = self.post_author_username(post);
        let actor_uri = format!("https://{}/users/{}", self.domain, username);
        serde_json::json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": format!("{}/delete/{}", post.id, unix_now()),
            "type": "Delete",
            "actor": actor_uri,
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "cc": [format!("{actor_uri}/followers")],
            "object": {
                "id": post.id,
                "type": "Tombstone"
            }
        })
    }

    pub fn spawn_activity_fanout(rt: Arc<Self>, activity: serde_json::Value) {
        let owner = rt.identity.handle.clone();
        Self::spawn_activity_fanout_as(rt, owner, activity);
    }

    pub fn build_note_object_with_context(&self, post: &SocialPost) -> serde_json::Value {
        let mut note = self.build_note_object(post);
        if let Some(obj) = note.as_object_mut() {
            obj.insert(
                "@context".to_string(),
                serde_json::Value::String("https://www.w3.org/ns/activitystreams".to_string()),
            );
        }
        note
    }

    pub async fn resolve_remote_actor_inbox(
        &self,
        actor_uri: &str,
        prefer_shared: bool,
    ) -> Option<String> {
        let trimmed = actor_uri.trim_end_matches('/');
        if !trimmed.starts_with("https://") {
            return None;
        }
        let cached = self
            .state
            .read()
            .unwrap()
            .cached_actor_inboxes
            .get(trimmed)
            .cloned();
        if let Some((inbox, shared)) = cached {
            return Some(if prefer_shared {
                shared.unwrap_or(inbox)
            } else {
                inbox
            });
        }

        let fallback = format!("{trimmed}/inbox");
        let Ok(resp) = safe_https_get_same_host(
            trimmed,
            "application/activity+json, application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"",
            256 * 1024,
        )
        .await
        else {
            return Some(fallback);
        };
        if resp.status != 200 {
            return Some(fallback);
        }
        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&resp.body) else {
            return Some(fallback);
        };
        let inbox = doc["inbox"]
            .as_str()
            .filter(|u| parse_https_url(u).is_ok())
            .map(String::from)
            .unwrap_or(fallback);
        let shared = doc["endpoints"]["sharedInbox"]
            .as_str()
            .filter(|u| parse_https_url(u).is_ok())
            .map(String::from);
        {
            let mut st = self.state.write().unwrap();
            if st.cached_actor_inboxes.len() < 4096
                || st.cached_actor_inboxes.contains_key(trimmed)
            {
                st.cached_actor_inboxes
                    .insert(trimmed.to_string(), (inbox.clone(), shared.clone()));
            }
        }
        Some(if prefer_shared {
            shared.unwrap_or(inbox)
        } else {
            inbox
        })
    }

    pub fn spawn_activity_fanout_as(
        rt: Arc<Self>,
        author_username: String,
        activity: serde_json::Value,
    ) {
        tokio::spawn(async move {
            let (followers, blocked) = {
                let st = rt.state.read().unwrap();
                let list: Vec<String> = if author_username == rt.identity.handle {
                    st.followers.iter().cloned().collect()
                } else {
                    st.members
                        .get(&author_username)
                        .map(|m| m.followers.iter().cloned().collect())
                        .unwrap_or_default()
                };
                (list, st.blocked_domains.clone())
            };
            let body = serde_json::to_vec(&activity).unwrap_or_default();
            let mut delivered_inboxes: BTreeSet<String> = BTreeSet::new();
            for follower_actor in followers {
                if let Some(actor_host) = extract_host_from_https(&follower_actor)
                    && blocked.contains(&actor_host)
                {
                    continue;
                }
                let Some(inbox) = rt.resolve_remote_actor_inbox(&follower_actor, true).await else {
                    continue;
                };
                if let Some(inbox_host) = extract_host_from_https(&inbox)
                    && blocked.contains(&inbox_host)
                {
                    continue;
                }
                if !delivered_inboxes.insert(inbox.clone()) {
                    continue;
                }
                if let Ok(headers) =
                    rt.sign_outbound_activity_headers_as(&author_username, &inbox, &body)
                {
                    let _ = safe_https_post(
                        &inbox,
                        "application/activity+json; charset=utf-8",
                        &headers,
                        &body,
                    )
                    .await;
                }
            }
        });
    }

    fn record_notification(&self, kind: &str, actor: &str, object_id: Option<String>, content: Option<String>) {
        let now = unix_now();
        let notif = NodeNotification {
            id: uuid::Uuid::new_v4().to_string(),
            kind: kind.to_string(),
            actor: actor.to_string(),
            object_id,
            content: content.map(|c| c.chars().take(280).collect()),
            created_at: format_rfc3339(now),
            created_ts: now,
        };
        let mut st = self.state.write().unwrap();
        st.notifications.insert(0, notif);
        if st.notifications.len() > MAX_NOTIFICATIONS {
            st.notifications.truncate(MAX_NOTIFICATIONS);
        }
        let _ = self.store.save_json("state.json", &*st, false);
    }

    fn build_actor_document(&self, st: &SocialPersistedState) -> serde_json::Value {
        let actor_path = format!("/users/{}", self.identity.handle);
        let actor_uri = format!("https://{}{}", self.domain, actor_path);
        let mut doc = serde_json::json!({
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
            "inbox": format!("{actor_uri}/inbox"),
            "outbox": format!("{actor_uri}/outbox"),
            "followers": format!("{actor_uri}/followers"),
            "publicKey": {
                "id": format!("{actor_uri}#main-key"),
                "owner": actor_uri,
                "publicKeyPem": self.identity.rsa_public_pem
            }
        });
        if let Some(obj) = doc.as_object_mut() {
            if let Some(avatar) = st.avatar_url.as_ref().or(st.theme.logo_data_url.as_ref()) {
                obj.insert(
                    "icon".to_string(),
                    serde_json::json!({ "type": "Image", "url": avatar }),
                );
            }
            if let Some(banner) = st.banner_url.as_ref().or(st.theme.banner_data_url.as_ref()) {
                obj.insert(
                    "image".to_string(),
                    serde_json::json!({ "type": "Image", "url": banner }),
                );
            }
        }
        doc
    }

    fn build_member_actor_document(&self, member: &MemberAccount) -> serde_json::Value {
        let actor_uri = format!("https://{}/users/{}", self.domain, member.handle);
        let mut doc = serde_json::json!({
            "@context": [
                "https://www.w3.org/ns/activitystreams",
                "https://w3id.org/security/v1"
            ],
            "id": actor_uri,
            "type": "Person",
            "preferredUsername": member.handle,
            "name": member.display_name,
            "summary": member.bio,
            "url": format!("https://{}/@{}", self.domain, member.handle),
            "inbox": format!("{actor_uri}/inbox"),
            "outbox": format!("{actor_uri}/outbox"),
            "followers": format!("{actor_uri}/followers"),
            "publicKey": {
                "id": format!("{actor_uri}#main-key"),
                "owner": actor_uri,
                "publicKeyPem": member.rsa_public_pem
            }
        });
        if let Some(obj) = doc.as_object_mut()
            && let Some(avatar) = &member.avatar_url
        {
            obj.insert(
                "icon".to_string(),
                serde_json::json!({ "type": "Image", "url": avatar }),
            );
        }
        doc
    }

    fn build_member_did_document(&self, member: &MemberAccount) -> serde_json::Value {
        serde_json::json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1"
            ],
            "id": member.did,
            "alsoKnownAs": [format!("at://{}.{}", member.handle, self.handle_domain)],
            "verificationMethod": [{
                "id": format!("{}#atproto", member.did),
                "type": "Multikey",
                "controller": member.did,
                "publicKeyMultibase": member.p256_public_multibase
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": format!("https://{}", self.domain)
            }]
        })
    }

    fn member_public_json(&self, member: &MemberAccount) -> serde_json::Value {
        serde_json::json!({
            "handle": member.handle,
            "acct": format!("@{}@{}", member.handle, self.handle_domain),
            "did": member.did,
            "display_name": member.display_name,
            "bio": member.bio,
            "avatar_url": member.avatar_url,
            "actor_uri": format!("https://{}/users/{}", self.domain, member.handle),
            "followers_count": member.followers.len(),
            "following_count": member.following.len(),
            "created_at": member.created_at
        })
    }

    /// Signs an outbound ActivityPub delivery with Mastodon-compatible
    /// `rsa-sha256` HTTP Signatures + RFC 7231 `Date` + raw-body `Digest`.
    pub fn sign_outbound_activity_headers(
        &self,
        inbox_url: &str,
        body: &[u8],
    ) -> Result<Vec<(String, String)>, String> {
        self.sign_outbound_activity_headers_as(&self.identity.handle, inbox_url, body)
    }

    pub fn sign_outbound_activity_headers_as(
        &self,
        username: &str,
        inbox_url: &str,
        body: &[u8],
    ) -> Result<Vec<(String, String)>, String> {
        let parsed = parse_https_url(inbox_url)?;
        let rsa_sk = self.rsa_signing_key_for(username)?;
        let signer = RsaSigningKey::<Sha256>::new(rsa_sk);

        let digest_hdr = format!("SHA-256={}", BASE64.encode(&Sha256::digest(body)));
        let date_hdr = format_http_date(unix_now());
        let signing_string = format!(
            "(request-target): post {}\nhost: {}\ndate: {}\ndigest: {}",
            parsed.path_and_query, parsed.host, date_hdr, digest_hdr
        );
        let sig = signer.sign(signing_string.as_bytes());
        let sig_b64 = BASE64.encode(&sig.to_bytes());
        let key_id = format!("https://{}/users/{username}#main-key", self.domain);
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

        // 1. Raw-body SHA-256 digest verification (case-insensitive algorithm, multi-digest aware).
        if !verify_sha256_digest_header(digest_hdr, &req.body) {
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
        self.build_accept_activity_as(&self.identity.handle, follow_activity)
    }

    pub fn build_accept_activity_as(
        &self,
        username: &str,
        follow_activity: &serde_json::Value,
    ) -> serde_json::Value {
        let actor = format!("https://{}/users/{username}", self.domain);
        let accept_id = format!("{actor}/accepts/{}", uuid::Uuid::new_v4());
        serde_json::json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": accept_id,
            "type": "Accept",
            "actor": actor,
            "object": follow_activity
        })
    }

    pub fn spawn_accept_follow(
        rt: Arc<Self>,
        follower_actor: String,
        follow_activity: serde_json::Value,
    ) {
        let owner = rt.identity.handle.clone();
        Self::spawn_accept_follow_as(rt, owner, follower_actor, follow_activity);
    }

    pub fn spawn_accept_follow_as(
        rt: Arc<Self>,
        username: String,
        follower_actor: String,
        follow_activity: serde_json::Value,
    ) {
        let trimmed = follower_actor.trim_end_matches('/').to_string();
        if !trimmed.starts_with("https://") {
            return;
        }
        tokio::spawn(async move {
            let blocked = rt.state.read().unwrap().blocked_domains.clone();
            if let Some(host) = extract_host_from_https(&trimmed)
                && blocked.contains(&host)
            {
                return;
            }
            let Some(inbox) = rt.resolve_remote_actor_inbox(&trimmed, false).await else {
                return;
            };
            if let Some(host) = extract_host_from_https(&inbox)
                && blocked.contains(&host)
            {
                return;
            }
            let accept = rt.build_accept_activity_as(&username, &follow_activity);
            let body = serde_json::to_vec(&accept).unwrap_or_default();
            if let Ok(headers) = rt.sign_outbound_activity_headers_as(&username, &inbox, &body) {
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
        let author = rt.post_author_username(&post).to_string();
        tokio::spawn(async move {
            let activity = rt.build_create_activity(&post);
            let body = serde_json::to_vec(&activity).unwrap_or_default();

            let (followers, blocked) = {
                let st = rt.state.read().unwrap();
                let follower_set: Vec<String> = if author == rt.identity.handle {
                    st.followers.iter().cloned().collect()
                } else {
                    st.members
                        .get(&author)
                        .map(|m| m.followers.iter().cloned().collect())
                        .unwrap_or_default()
                };
                (follower_set, st.blocked_domains.clone())
            };

            let mut delivered_inboxes: BTreeSet<String> = BTreeSet::new();
            for follower_actor in followers {
                if let Some(host) = extract_host_from_https(&follower_actor)
                    && blocked.contains(&host)
                {
                    continue;
                }
                let Some(inbox) = rt.resolve_remote_actor_inbox(&follower_actor, true).await else {
                    continue;
                };
                if let Some(host) = extract_host_from_https(&inbox)
                    && blocked.contains(&host)
                {
                    continue;
                }
                if !delivered_inboxes.insert(inbox.clone()) {
                    continue;
                }
                if let Ok(headers) = rt.sign_outbound_activity_headers_as(&author, &inbox, &body) {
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
        let inbox_path = format!("{actor_path}/inbox");
        let profile_path = format!("/@{}", self.identity.handle);

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/health") => {
                let st = self.state.read().unwrap();
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "role": "social_pds",
                        "domain": self.domain,
                        "handle": format!("@{}@{}", self.identity.handle, self.handle_domain),
                        "did": self.identity.did,
                        "retention": self.retention.as_str(),
                        "sev_snp_attested": self.sev_snp_attested,
                        "posts_count": st.posts.len(),
                        "followers_count": st.followers.len(),
                        "following_count": st.following.len(),
                        "notifications_count": st.notifications.len(),
                        "members_count": st.members.len(),
                        "firehose_seq": st.firehose_seq,
                        "uptime_secs": unix_now().saturating_sub(self.started_at)
                    }),
                )
            }
            ("GET", "/.well-known/webfinger") => {
                let resource = req
                    .query_param("resource")
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                let acct = resource.strip_prefix("acct:").unwrap_or("");
                let Some((user_part, host_part)) = acct.split_once('@') else {
                    return HttpResponse::json(404, &serde_json::json!({"error": "not_found"}));
                };
                if host_part != self.handle_domain && host_part != self.domain {
                    return HttpResponse::json(404, &serde_json::json!({"error": "not_found"}));
                }
                let matched_handle = if user_part == self.identity.handle {
                    Some(self.identity.handle.clone())
                } else {
                    let st = self.state.read().unwrap();
                    if st.members.contains_key(user_part) {
                        Some(user_part.to_string())
                    } else {
                        None
                    }
                };
                let Some(handle) = matched_handle else {
                    return HttpResponse::json(404, &serde_json::json!({"error": "not_found"}));
                };
                let user_actor_path = format!("/users/{handle}");
                let user_profile_path = format!("/@{handle}");
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "subject": format!("acct:{}@{}", handle, self.handle_domain),
                        "aliases": [format!("https://{}{}", self.domain, user_actor_path)],
                        "links": [
                            {
                                "rel": "self",
                                "type": "application/activity+json",
                                "href": format!("https://{}{}", self.domain, user_actor_path)
                            },
                            {
                                "rel": "http://webfinger.net/rel/profile-page",
                                "type": "text/html",
                                "href": format!("https://{}{}", self.domain, user_profile_path)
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
                let total_users = 1 + st.members.len();
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "version": "2.0",
                        "software": { "name": "elektrine-social-pds", "version": "1.0.0" },
                        "protocols": ["activitypub", "atproto"],
                        "usage": {
                            "users": { "total": total_users, "activeMonth": total_users, "activeHalfyear": total_users },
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
            ("GET", p) if p.starts_with("/users/") => {
                let rest = &p["/users/".len()..];
                let mut segs = rest.split('/');
                let handle = segs.next().unwrap_or("");
                let sub = segs.next();
                if segs.next().is_some() || handle.is_empty() {
                    return HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"}));
                }
                let is_owner = handle == self.identity.handle;
                let st = self.state.read().unwrap();
                if !is_owner && !st.members.contains_key(handle) {
                    return HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"}));
                }
                match sub {
                    None => {
                        if is_owner {
                            HttpResponse::activity_json(200, &self.build_actor_document(&st))
                        } else {
                            let member = st.members.get(handle).unwrap();
                            HttpResponse::activity_json(200, &self.build_member_actor_document(member))
                        }
                    }
                    Some("did.json") => {
                        if is_owner {
                            HttpResponse::json(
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
                            )
                        } else {
                            let member = st.members.get(handle).unwrap();
                            HttpResponse::json(200, &self.build_member_did_document(member))
                        }
                    }
                    Some("outbox") => {
                        let items: Vec<serde_json::Value> = st
                            .posts
                            .iter()
                            .rev()
                            .filter(|post| {
                                post.visibility == "public"
                                    && self.post_author_username(post) == handle
                            })
                            .take(50)
                            .map(|post| self.build_create_activity(post))
                            .collect();
                        HttpResponse::activity_json(
                            200,
                            &serde_json::json!({
                                "@context": "https://www.w3.org/ns/activitystreams",
                                "id": format!("https://{}/users/{handle}/outbox", self.domain),
                                "type": "OrderedCollection",
                                "totalItems": items.len(),
                                "orderedItems": items
                            }),
                        )
                    }
                    Some("followers") => {
                        let count = if is_owner {
                            st.followers.len()
                        } else {
                            st.members.get(handle).map(|m| m.followers.len()).unwrap_or(0)
                        };
                        HttpResponse::activity_json(
                            200,
                            &serde_json::json!({
                                "@context": "https://www.w3.org/ns/activitystreams",
                                "id": format!("https://{}/users/{handle}/followers", self.domain),
                                "type": "OrderedCollection",
                                "totalItems": count
                            }),
                        )
                    }
                    _ => HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"})),
                }
            }
            ("GET", p) if p.starts_with("/posts/") => {
                let (post_path, is_activity) = match p.strip_suffix("/activity") {
                    Some(base) => (base, true),
                    None => (p, false),
                };
                let full_id = format!("https://{}{post_path}", self.domain);
                let slug = post_path.trim_start_matches("/posts/").trim_end_matches('/');
                let st = self.state.read().unwrap();
                let Some(post) = st.posts.iter().find(|post| {
                    post.visibility == "public"
                        && (post.id == full_id
                            || post.rkey == slug
                            || post.id.ends_with(&format!("/posts/{slug}")))
                }) else {
                    return HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"}));
                };
                if is_activity {
                    return HttpResponse::activity_json(200, &self.build_create_activity(post));
                }
                let accept = req.header("accept").unwrap_or("");
                let wants_ap = accept.contains("application/activity+json")
                    || accept.contains("application/ld+json");
                let wants_html = accept.contains("text/html") && !wants_ap;
                if wants_html {
                    let mut resp = HttpResponse::text(302, "text/plain; charset=utf-8", b"Found");
                    resp.extra_headers
                        .push(("Location".to_string(), "/timeline".to_string()));
                    resp
                } else {
                    HttpResponse::activity_json(200, &self.build_note_object_with_context(post))
                }
            }
            ("GET", p) if p.starts_with("/activities/") => {
                let slug = p.trim_start_matches("/activities/").trim_end_matches('/');
                let st = self.state.read().unwrap();
                let Some(post) = st.posts.iter().find(|post| {
                    post.visibility == "public"
                        && (post.rkey == slug || post.id.ends_with(&format!("/posts/{slug}")))
                }) else {
                    return HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"}));
                };
                HttpResponse::activity_json(200, &self.build_create_activity(post))
            }
            ("POST", p) if p == inbox_path || p == "/inbox" || (p.starts_with("/users/") && p.ends_with("/inbox")) => {
                let target_handle = if p == "/inbox" {
                    self.identity.handle.clone()
                } else {
                    let h = p
                        .strip_prefix("/users/")
                        .and_then(|s| s.strip_suffix("/inbox"))
                        .unwrap_or("");
                    if h == self.identity.handle {
                        self.identity.handle.clone()
                    } else if self.state.read().unwrap().members.contains_key(h) {
                        h.to_string()
                    } else {
                        return HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"}));
                    }
                };
                match self.verify_inbound_activity(&req).await {
                    Ok(activity) => {
                        // For shared /inbox, infer target handle from activity["object"] (or
                        // nested activity["object"]["object"] for Undo Follow) if it targets a member.
                        let resolved_target = if p == "/inbox" {
                            let prefix = format!("https://{}/users/", self.domain);
                            activity["object"]
                                .as_str()
                                .or_else(|| activity["object"]["object"].as_str())
                                .and_then(|o| o.strip_prefix(&prefix))
                                .map(|s| s.trim_end_matches('/').to_string())
                                .filter(|h| {
                                    h == &self.identity.handle
                                        || self.state.read().unwrap().members.contains_key(h)
                                })
                                .unwrap_or(target_handle)
                        } else {
                            target_handle
                        };
                        let local_actor_uri = format!("https://{}/users/{resolved_target}", self.domain);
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
                                if resolved_target == self.identity.handle {
                                    if st.followers.contains(actor) || st.followers.len() < 100_000 {
                                        st.followers.insert(actor.to_string());
                                        let _ = self.store.save_json("state.json", &*st, false);
                                        true
                                    } else {
                                        false
                                    }
                                } else if let Some(member) = st.members.get_mut(&resolved_target) {
                                    if member.followers.contains(actor) || member.followers.len() < 100_000 {
                                        member.followers.insert(actor.to_string());
                                        let _ = self.store.save_json("state.json", &*st, false);
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            };
                            if added_or_existing {
                                self.record_notification("follow", actor, Some(local_actor_uri), None);
                                Self::spawn_accept_follow_as(
                                    Arc::clone(self),
                                    resolved_target,
                                    actor.to_string(),
                                    activity.clone(),
                                );
                            }
                        } else if let Some(actor) = activity["actor"].as_str() {
                            match activity["type"].as_str() {
                                Some("Like") => {
                                    let obj = activity["object"].as_str().map(String::from);
                                    self.record_notification("like", actor, obj, None);
                                }
                                Some("Announce") => {
                                    let obj = activity["object"].as_str().map(String::from);
                                    self.record_notification("boost", actor, obj, None);
                                }
                                Some("Create") => {
                                    let obj_id = activity["object"]["id"].as_str().map(String::from);
                                    let content = activity["object"]["content"].as_str().map(String::from);
                                    let kind = if activity["object"]["inReplyTo"].is_string() {
                                        "reply"
                                    } else {
                                        "mention"
                                    };
                                    self.record_notification(kind, actor, obj_id, content);
                                }
                                Some("Undo")
                                    if activity["object"]["type"].as_str() == Some("Follow") =>
                                {
                                    let mut st = self.state.write().unwrap();
                                    if resolved_target == self.identity.handle {
                                        st.followers.remove(actor);
                                    } else if let Some(member) = st.members.get_mut(&resolved_target) {
                                        member.followers.remove(actor);
                                    }
                                    let _ = self.store.save_json("state.json", &*st, false);
                                }
                                _ => {}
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
                    .trim()
                    .to_ascii_lowercase();
                if handle == self.handle_domain || handle == self.domain {
                    return HttpResponse::json(200, &serde_json::json!({"did": self.identity.did}));
                }
                let suffix_a = format!(".{}", self.handle_domain);
                let suffix_b = format!(".{}", self.domain);
                let maybe_user = handle
                    .strip_suffix(&suffix_a)
                    .or_else(|| handle.strip_suffix(&suffix_b));
                if let Some(u) = maybe_user {
                    let st = self.state.read().unwrap();
                    if let Some(m) = st.members.get(u) {
                        return HttpResponse::json(200, &serde_json::json!({"did": m.did}));
                    }
                }
                HttpResponse::json(400, &serde_json::json!({"error": "InvalidRequest"}))
            }
            ("GET", "/xrpc/com.atproto.repo.describeRepo") => {
                let repo_param = req.query_param("repo").unwrap_or_default();
                let st = self.state.read().unwrap();
                let Some((target_user, target_did, target_handle_fqdn, _)) =
                    self.resolve_repo_target(&st, &repo_param)
                else {
                    return HttpResponse::json(400, &serde_json::json!({"error": "RepoNotFound"}));
                };
                let did_doc = if target_user == self.identity.handle {
                    serde_json::json!({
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
                    })
                } else {
                    self.build_member_did_document(st.members.get(&target_user).unwrap())
                };
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "handle": target_handle_fqdn,
                        "did": target_did,
                        "didDoc": did_doc,
                        "collections": ["app.bsky.feed.post"],
                        "handleIsCorrect": true
                    }),
                )
            }
            ("GET", "/xrpc/com.atproto.repo.getRecord") => {
                let repo_param = req.query_param("repo").unwrap_or_default();
                let collection = req.query_param("collection").unwrap_or_default();
                let rkey = req.query_param("rkey").unwrap_or_default();
                if (!collection.is_empty() && collection != "app.bsky.feed.post") || rkey.is_empty() {
                    return HttpResponse::json(400, &serde_json::json!({"error": "RecordNotFound"}));
                }
                let st = self.state.read().unwrap();
                let Some((target_user, target_did, _, _)) =
                    self.resolve_repo_target(&st, &repo_param)
                else {
                    return HttpResponse::json(400, &serde_json::json!({"error": "RepoNotFound"}));
                };
                let Some(p) = st.posts.iter().find(|p| {
                    p.visibility == "public"
                        && self.post_author_username(p) == target_user
                        && p.rkey == rkey
                }) else {
                    return HttpResponse::json(400, &serde_json::json!({"error": "RecordNotFound"}));
                };
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "uri": format!("at://{target_did}/app.bsky.feed.post/{}", p.rkey),
                        "cid": p.cid,
                        "value": {
                            "$type": "app.bsky.feed.post",
                            "text": p.content,
                            "createdAt": p.created_at
                        }
                    }),
                )
            }
            ("GET", "/xrpc/com.atproto.repo.listRecords") => {
                let repo_param = req.query_param("repo").unwrap_or_default();
                let collection = req.query_param("collection").unwrap_or_default();
                let limit = req
                    .query_param("limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(50)
                    .clamp(1, 100);
                let cursor = req.query_param("cursor").unwrap_or_default();
                let reverse = matches!(
                    req.query_param("reverse")
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .as_str(),
                    "true" | "1"
                );
                let st = self.state.read().unwrap();
                let Some((target_user, target_did, _, _)) =
                    self.resolve_repo_target(&st, &repo_param)
                else {
                    return HttpResponse::json(400, &serde_json::json!({"error": "RepoNotFound"}));
                };
                if !collection.is_empty() && collection != "app.bsky.feed.post" {
                    return HttpResponse::json(200, &serde_json::json!({"records": []}));
                }
                let mut matching: Vec<&SocialPost> = st
                    .posts
                    .iter()
                    .filter(|p| p.visibility == "public" && self.post_author_username(p) == target_user)
                    .collect();
                if !reverse {
                    matching.reverse();
                }
                let start_idx = if cursor.is_empty() {
                    0
                } else {
                    matching
                        .iter()
                        .position(|p| p.rkey == cursor)
                        .map(|idx| idx + 1)
                        .unwrap_or(matching.len())
                };
                let slice: Vec<&SocialPost> = matching.into_iter().skip(start_idx).collect();
                let has_more = slice.len() > limit;
                let page: Vec<&SocialPost> = slice.into_iter().take(limit).collect();
                let next_cursor = if has_more {
                    page.last().map(|p| p.rkey.clone())
                } else {
                    None
                };
                let records: Vec<serde_json::Value> = page
                    .into_iter()
                    .map(|p| {
                        serde_json::json!({
                            "uri": format!("at://{target_did}/app.bsky.feed.post/{}", p.rkey),
                            "cid": p.cid,
                            "value": {
                                "$type": "app.bsky.feed.post",
                                "text": p.content,
                                "createdAt": p.created_at
                            }
                        })
                    })
                    .collect();
                let mut body = serde_json::json!({"records": records});
                if let Some(c) = next_cursor {
                    body["cursor"] = serde_json::Value::String(c);
                }
                HttpResponse::json(200, &body)
            }
            ("GET", "/xrpc/com.atproto.sync.getRepoStatus") => {
                let did_param = req.query_param("did").unwrap_or_default();
                let target = {
                    let st = self.state.read().unwrap();
                    self.resolve_repo_target(&st, &did_param)
                };
                let Some((target_user, target_did, _, p256_b64)) = target else {
                    return HttpResponse::json(400, &serde_json::json!({"error": "RepoNotFound"}));
                };
                let Ok(head) = self.ensure_repo_head(&target_user, &target_did, &p256_b64) else {
                    return HttpResponse::json(500, &serde_json::json!({"error": "InternalError"}));
                };
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "did": target_did,
                        "active": true,
                        "rev": head.rev
                    }),
                )
            }
            ("GET", "/xrpc/com.atproto.sync.getLatestCommit") => {
                let did_param = req.query_param("did").unwrap_or_default();
                let target = {
                    let st = self.state.read().unwrap();
                    self.resolve_repo_target(&st, &did_param)
                };
                let Some((target_user, target_did, _, p256_b64)) = target else {
                    return HttpResponse::json(400, &serde_json::json!({"error": "RepoNotFound"}));
                };
                let Ok(head) = self.ensure_repo_head(&target_user, &target_did, &p256_b64) else {
                    return HttpResponse::json(500, &serde_json::json!({"error": "InternalError"}));
                };
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "cid": head.commit_cid,
                        "rev": head.rev
                    }),
                )
            }
            ("GET", "/xrpc/com.atproto.sync.getRepo") => {
                let did_param = req.query_param("did").unwrap_or_default();
                let target = {
                    let st = self.state.read().unwrap();
                    self.resolve_repo_target(&st, &did_param)
                };
                let Some((target_user, target_did, _, p256_b64)) = target else {
                    return HttpResponse::json(404, &serde_json::json!({"error": "RepoNotFound"}));
                };
                let Ok((_head, car_bytes)) =
                    self.export_cached_repo_car(&target_user, &target_did, &p256_b64)
                else {
                    return HttpResponse::json(500, &serde_json::json!({"error": "InternalError"}));
                };
                HttpResponse::text(200, "application/vnd.ipld.car", car_bytes)
            }
            ("POST", "/xrpc/com.atproto.repo.createRecord") => {
                if !self.is_client_or_signed_admin(&req) {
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
                if let Some(col) = parsed["collection"].as_str()
                    && !col.is_empty()
                    && col != "app.bsky.feed.post"
                {
                    return HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "UnsupportedCollection"}),
                    );
                }
                let repo_param = parsed["repo"].as_str().unwrap_or("");
                let target = {
                    let st = self.state.read().unwrap();
                    self.resolve_repo_target(&st, repo_param)
                };
                let Some((target_user, target_did, _, p256_b64)) = target else {
                    return HttpResponse::json(400, &serde_json::json!({"error": "RepoNotFound"}));
                };
                let text = parsed["record"]["text"].as_str().unwrap_or("").to_string();
                match self.create_post_as(
                    Some(&target_user),
                    text,
                    None,
                    None,
                    "public".to_string(),
                    None,
                    Vec::new(),
                ) {
                    Ok(post) => {
                        let cid = post.cid.clone();
                        let rkey = post.rkey.clone();
                        let commit_info = self
                            .ensure_repo_head(&target_user, &target_did, &p256_b64)
                            .ok();
                        Self::spawn_outbound_fanout(Arc::clone(self), post);
                        let mut resp_json = serde_json::json!({
                            "uri": format!("at://{target_did}/app.bsky.feed.post/{rkey}"),
                            "cid": cid
                        });
                        if let Some(head) = commit_info {
                            resp_json["commit"] = serde_json::json!({
                                "cid": head.commit_cid,
                                "rev": head.rev
                            });
                        }
                        HttpResponse::json(200, &resp_json)
                    }
                    Err(e) => HttpResponse::json(400, &serde_json::json!({"error": e})),
                }
            }
            ("GET", "/xrpc/com.atproto.sync.listRepos") => {
                let targets: Vec<(String, String, String)> = {
                    let st = self.state.read().unwrap();
                    let mut list = vec![(
                        self.identity.handle.clone(),
                        self.identity.did.clone(),
                        self.identity.p256_private_pkcs8_b64.clone(),
                    )];
                    for m in st.members.values() {
                        list.push((
                            m.handle.clone(),
                            m.did.clone(),
                            m.p256_private_pkcs8_b64.clone(),
                        ));
                    }
                    list
                };
                let mut repos = Vec::with_capacity(targets.len());
                for (u, did, p256_b64) in targets {
                    if let Ok(head) = self.ensure_repo_head(&u, &did, &p256_b64) {
                        repos.push(serde_json::json!({
                            "did": did,
                            "head": head.commit_cid,
                            "rev": head.rev,
                            "active": true
                        }));
                    }
                }
                HttpResponse::json(200, &serde_json::json!({ "repos": repos }))
            }
            ("POST", "/xrpc/com.atproto.repo.uploadBlob") => {
                if !self.is_client_or_signed_admin(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"error": "AuthMissing"}));
                }
                if req.body.is_empty() || req.body.len() > MAX_BLOB_BYTES {
                    return HttpResponse::json(
                        413,
                        &serde_json::json!({"error": "BlobTooLarge"}),
                    );
                }
                let mime = req
                    .header("content-type")
                    .unwrap_or("application/octet-stream")
                    .split(';')
                    .next()
                    .unwrap_or("application/octet-stream")
                    .trim()
                    .to_string();
                let cid = cid_to_string(&cid_v1_raw(&req.body));
                let size = req.body.len();
                let mut blobs = self.blobs.write().unwrap();
                let current_total: usize = blobs.values().map(|(_, b)| b.len()).sum();
                if current_total.saturating_add(size) > MAX_TOTAL_BLOB_BYTES {
                    return HttpResponse::json(
                        413,
                        &serde_json::json!({"error": "BlobQuotaExceeded"}),
                    );
                }
                blobs.insert(cid.clone(), (mime.clone(), req.body.clone()));
                drop(blobs);
                if self.retention == RetentionMode::SealedNvme {
                    let _ = self.store.save_blob(&cid, &mime, &req.body, MAX_PERSISTED_BLOB_BYTES);
                }
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "blob": {
                            "$type": "blob",
                            "ref": { "$link": cid },
                            "mimeType": mime,
                            "size": size
                        }
                    }),
                )
            }
            ("GET", "/xrpc/com.atproto.sync.getBlob") => {
                let cid = req.query_param("cid").unwrap_or_default();
                let blobs = self.blobs.read().unwrap();
                match blobs.get(&cid) {
                    Some((mime, bytes)) => HttpResponse::text(200, mime, bytes.clone()),
                    None => HttpResponse::json(404, &serde_json::json!({"error": "BlobNotFound"})),
                }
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
                        let uname = self.post_author_username(p);
                        let account = if uname != self.identity.handle
                            && let Some(m) = st.members.get(uname)
                        {
                            serde_json::json!({
                                "username": m.handle,
                                "acct": format!("{}@{}", m.handle, self.handle_domain),
                                "display_name": m.display_name,
                                "avatar": m.avatar_url,
                                "header": null
                            })
                        } else {
                            serde_json::json!({
                                "username": self.identity.handle,
                                "acct": format!("{}@{}", self.identity.handle, self.handle_domain),
                                "display_name": st.theme.title,
                                "avatar": st.avatar_url.as_ref().or(st.theme.logo_data_url.as_ref()),
                                "header": st.banner_url.as_ref().or(st.theme.banner_data_url.as_ref())
                            })
                        };
                        serde_json::json!({
                            "id": p.rkey,
                            "uri": p.id,
                            "created_at": p.created_at,
                            "content": format!("<p>{}</p>", escape_html(&p.content)),
                            "visibility": p.visibility,
                            "edited_at": p.edited_at,
                            "in_reply_to_id": p.in_reply_to,
                            "media_attachments": p.attachments.iter().enumerate().map(|(i, a)| {
                                serde_json::json!({
                                    "id": format!("{}-{i}", p.rkey),
                                    "type": if a.media_type.starts_with("video/") { "video" } else { "image" },
                                    "url": a.url,
                                    "preview_url": a.url,
                                    "description": a.alt
                                })
                            }).collect::<Vec<_>>(),
                            "account": account
                        })
                    })
                    .collect();
                HttpResponse::json(200, &serde_json::Value::Array(items))
            }
            ("POST", "/api/v1/statuses") | ("POST", "/api/admin/posts") => {
                let authorized = if req.path == "/api/admin/posts" {
                    self.is_admin_authorized(&req)
                } else {
                    self.is_client_or_signed_admin(&req)
                };
                if !authorized {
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
                let status = parsed["status"]
                    .as_str()
                    .or_else(|| parsed["content"].as_str())
                    .unwrap_or("")
                    .to_string();
                let author_handle = parsed["author_handle"]
                    .as_str()
                    .or_else(|| parsed["author_username"].as_str());
                let title = parsed["title"].as_str().map(String::from);
                let link_url = parsed["link_url"].as_str().map(String::from);
                let vis = parsed["visibility"].as_str().unwrap_or("public").to_string();
                let in_reply_to = parsed["in_reply_to"]
                    .as_str()
                    .or_else(|| parsed["in_reply_to_id"].as_str())
                    .map(String::from);
                let attachments: Vec<PostAttachment> = parsed["attachments"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| serde_json::from_value::<PostAttachment>(v.clone()).ok())
                            .collect()
                    })
                    .unwrap_or_default();
                match self.create_post_as(
                    author_handle,
                    status,
                    title,
                    link_url,
                    vis,
                    in_reply_to,
                    attachments,
                ) {
                    Ok(post) => {
                        let resp_val = serde_json::to_value(&post).unwrap();
                        Self::spawn_outbound_fanout(Arc::clone(self), post);
                        HttpResponse::json(200, &resp_val)
                    }
                    Err(e) => HttpResponse::json(422, &serde_json::json!({"error": e})),
                }
            }
            ("GET", "/api/admin/members") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let st = self.state.read().unwrap();
                let members: Vec<serde_json::Value> = st
                    .members
                    .values()
                    .map(|m| self.member_public_json(m))
                    .collect();
                HttpResponse::json(200, &serde_json::json!({"ok": true, "members": members}))
            }
            ("POST", "/api/admin/members") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let handle = parsed["handle"]
                    .as_str()
                    .or_else(|| parsed["username"].as_str())
                    .unwrap_or("");
                let display_name = parsed["display_name"].as_str().map(String::from);
                let bio = parsed["bio"].as_str().map(String::from);
                let avatar_url = parsed["avatar_url"].as_str().map(String::from);
                match self.add_member(handle, display_name, bio, avatar_url) {
                    Ok(member) => HttpResponse::json(
                        200,
                        &serde_json::json!({"ok": true, "member": self.member_public_json(&member)}),
                    ),
                    Err(e) => HttpResponse::json(422, &serde_json::json!({"ok": false, "error": e})),
                }
            }
            ("DELETE", path) if path.starts_with("/api/admin/members/") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let handle = path.rsplit('/').next().unwrap_or("");
                match self.remove_member(handle) {
                    Ok(()) => HttpResponse::json(200, &serde_json::json!({"ok": true, "removed": handle})),
                    Err(e) => HttpResponse::json(404, &serde_json::json!({"ok": false, "error": e})),
                }
            }
            ("GET", "/api/admin/posts") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let st = self.state.read().unwrap();
                let posts: Vec<&SocialPost> = st.posts.iter().rev().take(100).collect();
                HttpResponse::json(200, &serde_json::json!({"ok": true, "posts": posts}))
            }
            ("PATCH", path) if path.starts_with("/api/admin/posts/") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let rkey = path.rsplit('/').next().unwrap_or("");
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let content = parsed["content"]
                    .as_str()
                    .or_else(|| parsed["status"].as_str())
                    .unwrap_or("")
                    .to_string();
                let attachments = parsed.get("attachments").and_then(|v| v.as_array()).map(|arr| {
                    arr.iter()
                        .filter_map(|item| serde_json::from_value::<PostAttachment>(item.clone()).ok())
                        .collect()
                });
                match self.update_post(rkey, content, attachments) {
                    Ok(post) => {
                        let author = self.post_author_username(&post).to_string();
                        let activity = self.build_update_activity(&post);
                        Self::spawn_activity_fanout_as(Arc::clone(self), author, activity);
                        HttpResponse::json(200, &serde_json::json!({"ok": true, "post": post}))
                    }
                    Err(e) => {
                        let status = if e == "post_not_found" { 404 } else { 422 };
                        HttpResponse::json(status, &serde_json::json!({"ok": false, "error": e}))
                    }
                }
            }
            ("DELETE", path) if path.starts_with("/api/admin/posts/") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let rkey = path.rsplit('/').next().unwrap_or("");
                match self.delete_post(rkey) {
                    Ok(removed) => {
                        let author = self.post_author_username(&removed).to_string();
                        let activity = self.build_delete_activity(&removed);
                        Self::spawn_activity_fanout_as(Arc::clone(self), author, activity);
                        HttpResponse::json(200, &serde_json::json!({"ok": true, "deleted": removed.rkey}))
                    }
                    Err(e) => HttpResponse::json(404, &serde_json::json!({"ok": false, "error": e})),
                }
            }
            ("GET", "/api/admin/notifications") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let st = self.state.read().unwrap();
                HttpResponse::json(
                    200,
                    &serde_json::json!({"ok": true, "notifications": st.notifications}),
                )
            }
            ("POST", "/api/admin/interact") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let action = parsed["action"].as_str().unwrap_or("");
                let target = parsed["target"]
                    .as_str()
                    .or_else(|| parsed["object"].as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let inbox = parsed["inbox"]
                    .as_str()
                    .map(|s| s.trim().to_string())
                    .filter(|s| s.starts_with("https://"))
                    .unwrap_or_else(|| format!("{}/inbox", target.trim_end_matches('/')));
                if !target.starts_with("https://") || !inbox.starts_with("https://") {
                    return HttpResponse::json(
                        422,
                        &serde_json::json!({"ok": false, "error": "invalid_target_url"}),
                    );
                }
                let actor_uri = format!("https://{}{}", self.domain, actor_path);
                let act_id = format!("https://{}/activities/{}", self.domain, uuid::Uuid::new_v4());
                let activity = match action {
                    "follow" => {
                        let mut st = self.state.write().unwrap();
                        st.following.insert(target.clone());
                        let _ = self.store.save_json("state.json", &*st, false);
                        serde_json::json!({
                            "@context": "https://www.w3.org/ns/activitystreams",
                            "id": act_id,
                            "type": "Follow",
                            "actor": actor_uri,
                            "object": target
                        })
                    }
                    "unfollow" => {
                        let mut st = self.state.write().unwrap();
                        st.following.remove(&target);
                        let _ = self.store.save_json("state.json", &*st, false);
                        serde_json::json!({
                            "@context": "https://www.w3.org/ns/activitystreams",
                            "id": act_id,
                            "type": "Undo",
                            "actor": actor_uri,
                            "object": {
                                "type": "Follow",
                                "actor": actor_uri,
                                "object": target
                            }
                        })
                    }
                    "like" => serde_json::json!({
                        "@context": "https://www.w3.org/ns/activitystreams",
                        "id": act_id,
                        "type": "Like",
                        "actor": actor_uri,
                        "object": target
                    }),
                    "announce" | "boost" => serde_json::json!({
                        "@context": "https://www.w3.org/ns/activitystreams",
                        "id": act_id,
                        "type": "Announce",
                        "actor": actor_uri,
                        "to": ["https://www.w3.org/ns/activitystreams#Public"],
                        "cc": [format!("{actor_uri}/followers")],
                        "object": target
                    }),
                    _ => {
                        return HttpResponse::json(
                            422,
                            &serde_json::json!({"ok": false, "error": "invalid_action"}),
                        );
                    }
                };
                let body = serde_json::to_vec(&activity).unwrap_or_default();
                let rt = Arc::clone(self);
                tokio::spawn(async move {
                    if let Ok(headers) = rt.sign_outbound_activity_headers(&inbox, &body) {
                        let _ = safe_https_post(&inbox, "application/activity+json", &headers, &body).await;
                    }
                });
                HttpResponse::json(202, &serde_json::json!({"ok": true, "activity": activity}))
            }
            ("POST", "/api/admin/request-crawl") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let relay = self
                    .atproto_relay_url
                    .clone()
                    .unwrap_or_else(|| "https://bsky.network".to_string());
                let crawl_url = format!("{relay}/xrpc/com.atproto.sync.requestCrawl");
                let payload = serde_json::to_vec(&serde_json::json!({
                    "hostname": self.domain
                }))
                .unwrap_or_default();
                match safe_https_post(&crawl_url, "application/json", &[], &payload).await {
                    Ok(status) if (200..300).contains(&status) => {
                        HttpResponse::json(200, &serde_json::json!({"ok": true, "relay": relay}))
                    }
                    Ok(status) => HttpResponse::json(
                        502,
                        &serde_json::json!({"ok": false, "relay": relay, "status": status}),
                    ),
                    Err(e) => HttpResponse::json(
                        502,
                        &serde_json::json!({"ok": false, "relay": relay, "error": e}),
                    ),
                }
            }
            ("GET", "/api/admin/export") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let st = self.state.read().unwrap();
                let members: Vec<serde_json::Value> = st
                    .members
                    .values()
                    .map(|m| self.member_public_json(m))
                    .collect();
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "domain": self.domain,
                        "handle": format!("@{}@{}", self.identity.handle, self.handle_domain),
                        "did": self.identity.did,
                        "theme": st.theme,
                        "avatar_url": st.avatar_url,
                        "banner_url": st.banner_url,
                        "followers_count": st.followers.len(),
                        "following_count": st.following.len(),
                        "members": members,
                        "posts": st.posts,
                        "notifications": st.notifications
                    }),
                )
            }
            // -- Admin Theme Studio & Encrypted Export -------------------------
            ("POST", "/api/admin/theme") => {
                if !crate::http::verify_signed_admin_request_now(&self.admin_token, &req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let raw_val = serde_json::from_slice::<serde_json::Value>(&req.body).ok();
                match ThemeConfig::from_json_slice(&req.body) {
                    Ok(clean) => {
                        let mut st = self.state.write().unwrap();
                        st.theme = clean.clone();
                        if let Some(val) = raw_val {
                            if let Some(av) = val.get("avatar_url") {
                                st.avatar_url = av
                                    .as_str()
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| s.starts_with("https://") && s.len() <= 1024);
                            }
                            if let Some(bn) = val.get("banner_url") {
                                st.banner_url = bn
                                    .as_str()
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| s.starts_with("https://") && s.len() <= 1024);
                            }
                        }
                        let _ = self.store.save_json("state.json", &*st, false);
                        HttpResponse::json(200, &serde_json::json!({"ok": true, "theme": clean}))
                    }
                    Err(_) => HttpResponse::json(400, &serde_json::json!({"ok": false})),
                }
            }
            ("POST", "/api/admin/config") => {
                if !crate::http::verify_signed_admin_request_now(&self.admin_token, &req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let mut st = self.state.write().unwrap();
                if let Some(limit) = parsed.get("char_limit").and_then(|v| v.as_u64()) {
                    st.char_limit = (limit as usize).clamp(280, 50_000);
                }
                if let Some(list) = parsed.get("blocked_domains").and_then(|v| v.as_array()) {
                    st.blocked_domains = list
                        .iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                        .filter(|s| is_valid_domain_entry(s))
                        .take(256)
                        .collect();
                }
                let _ = self.store.save_json("state.json", &*st, false);
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "char_limit": st.char_limit,
                        "blocked_domains": st.blocked_domains
                    }),
                )
            }
            ("POST", "/api/admin/export") => {
                if !self.is_admin_authorized(&req) {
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
                let public_members: Vec<serde_json::Value> = st
                    .members
                    .values()
                    .map(|m| self.member_public_json(m))
                    .collect();
                let public_state = serde_json::json!({
                    "posts": st.posts,
                    "followers": st.followers,
                    "following": st.following,
                    "blocked_domains": st.blocked_domains,
                    "theme": st.theme,
                    "char_limit": st.char_limit,
                    "avatar_url": st.avatar_url,
                    "banner_url": st.banner_url,
                    "notifications": st.notifications,
                    "members": public_members
                });
                let bundle = serde_json::json!({
                    "identity": public_identity,
                    "state": public_state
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
            ("GET", "/timeline") | ("GET", "/timeline/") => {
                HttpResponse::redirect(302, "https://elektrine.com/timeline?filter=nodes")
            }
            ("GET", p) if p == "/" || p == profile_path || p.starts_with("/@") => {
                let accept = req.header("accept").unwrap_or("").to_ascii_lowercase();
                let wants_ap = accept.contains("application/activity+json")
                    || accept.contains("application/ld+json");
                if let Some(member_handle) = p.strip_prefix("/@")
                    && member_handle != self.identity.handle
                {
                    let st = self.state.read().unwrap();
                    if let Some(member) = st.members.get(member_handle) {
                        if wants_ap {
                            return HttpResponse::activity_json(
                                200,
                                &self.build_member_actor_document(member),
                            );
                        }
                        return HttpResponse::redirect(
                            302,
                            format!("https://elektrine.com/@{}", member.handle),
                        );
                    }
                    return HttpResponse::json(
                        404,
                        &serde_json::json!({"ok": false, "error": "not_found"}),
                    );
                }
                if wants_ap {
                    let st = self.state.read().unwrap();
                    return HttpResponse::activity_json(200, &self.build_actor_document(&st));
                }
                HttpResponse::redirect(302, &self.profile_url)
            }
            _ => HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"})),
        }
    }
}

fn is_valid_domain_entry(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

fn parse_env_blocked_domains(key: &str) -> BTreeSet<String> {
    std::env::var(key)
        .unwrap_or_default()
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| is_valid_domain_entry(s))
        .take(256)
        .collect()
}

fn verify_sha256_digest_header(digest_hdr: &str, body: &[u8]) -> bool {
    let expected = BASE64.encode(&Sha256::digest(body));
    let mut matched_sha256 = false;
    for part in digest_hdr.split(',') {
        let Some((algo, val)) = part.trim().split_once('=') else {
            continue;
        };
        if algo.trim().eq_ignore_ascii_case("sha-256") {
            if !bool::from(val.trim().as_bytes().ct_eq(expected.as_bytes())) {
                return false;
            }
            matched_sha256 = true;
        }
    }
    matched_sha256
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

fn sanitize_attachments(attachments: Vec<PostAttachment>) -> Vec<PostAttachment> {
    attachments
        .into_iter()
        .take(4)
        .filter_map(|a| {
            let url = a.url.trim().to_string();
            if url.starts_with("https://") && url.len() <= 1024 {
                let media_type = a.media_type.trim();
                let clean_mime = if media_type.starts_with("image/")
                    || media_type.starts_with("video/")
                    || media_type.starts_with("audio/")
                {
                    media_type.chars().take(64).collect()
                } else {
                    "image/jpeg".to_string()
                };
                Some(PostAttachment {
                    url,
                    media_type: clean_mime,
                    alt: a.alt.trim().chars().take(500).collect(),
                })
            } else {
                None
            }
        })
        .collect()
}

pub async fn run_server(listen: SocketAddr) -> Result<(), String> {
    let runtime = Arc::new(SocialPdsRuntime::from_env()?);
    let http_rt = Arc::clone(&runtime);
    let ws_rt = Arc::clone(&runtime);
    serve_with_ws(
        listen,
        move |req| {
            let rt = Arc::clone(&http_rt);
            async move { rt.handle(req).await }
        },
        move |req, stream| {
            let rt = Arc::clone(&ws_rt);
            async move { rt.handle_ws(req, stream).await }
        },
    )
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

        let timeline = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/timeline".into(),
                query: String::new(),
                headers: HashMap::from([("accept".into(), "text/html".into())]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(timeline.status, 302);
        let tl_loc = timeline
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str());
        assert_eq!(tl_loc, Some("https://elektrine.com/timeline?filter=nodes"));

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

    fn signed_admin_hdr(tok: &str, method: &str, path: &str, body: &[u8]) -> HashMap<String, String> {
        let ts = unix_now() as i64;
        let nonce = format!("n-{}", uuid::Uuid::new_v4());
        let sig = crate::http::compute_admin_hmac_hex(tok, method, path, ts, Some(&nonce), body)
            .unwrap();
        HashMap::from([
            ("authorization".into(), format!("Bearer {tok}")),
            ("x-elektrine-timestamp".into(), ts.to_string()),
            ("x-elektrine-nonce".into(), nonce),
            ("x-elektrine-signature".into(), sig),
        ])
    }

    #[tokio::test]
    async fn social_pds_edit_delete_attachments_blobs_avatar_and_firehose() {
        let pds = test_pds();
        let tok = pds.admin_token.clone();
        let auth_hdr = || HashMap::from([("authorization".into(), format!("Bearer {tok}"))]);

        // Bare Bearer without HMAC signature must be rejected on /api/admin/* endpoints.
        let unsigned_resp = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/api/admin/posts".into(),
                query: String::new(),
                headers: auth_hdr(),
                body: br#"{"content":"unsigned"}"#.to_vec(),
            })
            .await;
        assert_eq!(unsigned_resp.status, 401);

        // Upload & fetch blob
        let mut blob_hdr = auth_hdr();
        blob_hdr.insert("content-type".into(), "image/png".into());
        let upload_resp = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/xrpc/com.atproto.repo.uploadBlob".into(),
                query: String::new(),
                headers: blob_hdr,
                body: b"\x89PNG\r\n\x1a\ntestblob".to_vec(),
            })
            .await;
        assert_eq!(upload_resp.status, 200);
        let blob_json: serde_json::Value = serde_json::from_slice(&upload_resp.body).unwrap();
        let cid = blob_json["blob"]["ref"]["$link"].as_str().unwrap().to_string();
        assert!(cid.starts_with("bafk"));

        let get_blob = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.sync.getBlob".into(),
                query: format!("cid={cid}"),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(get_blob.status, 200);
        assert_eq!(get_blob.body, b"\x89PNG\r\n\x1a\ntestblob");

        // Create post with attachment + in_reply_to
        let create_body = br#"{"content":"Hello media!","in_reply_to":"https://remote.example/posts/1","attachments":[{"url":"https://elektrine.com/uploads/a.jpg","media_type":"image/jpeg","alt":"Test photo"}]}"#.to_vec();
        let create_resp = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/api/admin/posts".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "POST", "/api/admin/posts", &create_body),
                body: create_body,
            })
            .await;
        assert_eq!(create_resp.status, 200);
        let created: SocialPost = serde_json::from_slice(&create_resp.body).unwrap();
        assert_eq!(created.attachments.len(), 1);
        assert_eq!(created.in_reply_to.as_deref(), Some("https://remote.example/posts/1"));

        // Firehose commit frame emitted
        assert_eq!(pds.firehose_ring.read().unwrap().len(), 1);

        // Edit post
        let edit_path = format!("/api/admin/posts/{}", created.rkey);
        let edit_body = br#"{"content":"Hello edited!"}"#.to_vec();
        let edit_resp = pds
            .handle(HttpRequest {
                method: "PATCH".into(),
                path: edit_path.clone(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "PATCH", &edit_path, &edit_body),
                body: edit_body,
            })
            .await;
        assert_eq!(edit_resp.status, 200);
        let edit_json: serde_json::Value = serde_json::from_slice(&edit_resp.body).unwrap();
        assert_eq!(edit_json["post"]["content"], "Hello edited!");
        assert!(edit_json["post"]["edited_at"].is_string());
        assert_eq!(pds.firehose_ring.read().unwrap().len(), 2);

        // Delete post
        let del_path = format!("/api/admin/posts/{}", created.rkey);
        let del_resp = pds
            .handle(HttpRequest {
                method: "DELETE".into(),
                path: del_path.clone(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "DELETE", &del_path, &[]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(del_resp.status, 200);
        assert_eq!(pds.firehose_ring.read().unwrap().len(), 3);

        // Signed admin theme with avatar & banner updates Actor JSON
        let theme_body = br#"{"preset":"paper","title":"Alice Node","tagline":"Sovereign","avatar_url":"https://elektrine.com/uploads/av.png","banner_url":"https://elektrine.com/uploads/bn.png"}"#.to_vec();
        let ts = unix_now() as i64;
        let nonce = "n-theme-av-0001";
        let sig = crate::http::compute_admin_hmac_hex(
            &tok,
            "POST",
            "/api/admin/theme",
            ts,
            Some(nonce),
            &theme_body,
        )
        .unwrap();
        let theme_resp = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/api/admin/theme".into(),
                query: String::new(),
                headers: HashMap::from([
                    ("authorization".into(), format!("Bearer {tok}")),
                    ("x-elektrine-timestamp".into(), ts.to_string()),
                    ("x-elektrine-nonce".into(), nonce.into()),
                    ("x-elektrine-signature".into(), sig),
                ]),
                body: theme_body,
            })
            .await;
        assert_eq!(theme_resp.status, 200);

        let actor_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/users/alice".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        let actor_json: serde_json::Value = serde_json::from_slice(&actor_resp.body).unwrap();
        assert_eq!(actor_json["icon"]["url"], "https://elektrine.com/uploads/av.png");
        assert_eq!(actor_json["image"]["url"], "https://elektrine.com/uploads/bn.png");

        // Export & notifications endpoints
        let exp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/api/admin/export".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "GET", "/api/admin/export", &[]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(exp.status, 200);
        let notif = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/api/admin/notifications".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "GET", "/api/admin/notifications", &[]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(notif.status, 200);
    }

    #[tokio::test]
    async fn social_pds_multi_user_members_webfinger_actor_did_posting_and_removal() {
        let pds = test_pds();
        let tok = pds.admin_token.clone();
        let auth_hdr = || HashMap::from([("authorization".into(), format!("Bearer {tok}"))]);

        // Add member "bob"
        let add_body = br#"{"handle":"bob","display_name":"Bob Builder","bio":"Testing multi-user PDS","avatar_url":"https://elektrine.com/uploads/bob.png"}"#.to_vec();
        let add_resp = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/api/admin/members".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "POST", "/api/admin/members", &add_body),
                body: add_body,
            })
            .await;
        assert_eq!(add_resp.status, 200);
        let add_json: serde_json::Value = serde_json::from_slice(&add_resp.body).unwrap();
        let bob_did = add_json["member"]["did"].as_str().unwrap().to_string();
        assert_eq!(bob_did, format!("did:web:{}:users:bob", pds.handle_domain));
        assert!(add_json["member"].get("rsa_private_pkcs8_b64").is_none());
        assert!(add_json["member"].get("p256_private_pkcs8_b64").is_none());

        // List members
        let list_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/api/admin/members".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "GET", "/api/admin/members", &[]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(list_resp.status, 200);
        let list_json: serde_json::Value = serde_json::from_slice(&list_resp.body).unwrap();
        assert_eq!(list_json["members"].as_array().unwrap().len(), 1);

        // WebFinger for bob
        let wf_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/.well-known/webfinger".into(),
                query: format!("resource=acct:bob@{}", pds.handle_domain),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(wf_resp.status, 200);
        let wf_json: serde_json::Value = serde_json::from_slice(&wf_resp.body).unwrap();
        assert_eq!(wf_json["subject"], format!("acct:bob@{}", pds.handle_domain));

        // Member ActivityPub actor & DID doc have distinct keys
        let actor_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/users/bob".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(actor_resp.status, 200);
        let actor_json: serde_json::Value = serde_json::from_slice(&actor_resp.body).unwrap();
        assert_eq!(actor_json["preferredUsername"], "bob");
        assert_eq!(actor_json["name"], "Bob Builder");
        assert_ne!(
            actor_json["publicKey"]["publicKeyPem"].as_str().unwrap(),
            pds.identity.rsa_public_pem
        );

        let did_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/users/bob/did.json".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(did_resp.status, 200);
        let did_json: serde_json::Value = serde_json::from_slice(&did_resp.body).unwrap();
        assert_eq!(did_json["id"], bob_did);

        // ATProto resolveHandle & listRepos
        let res_handle = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.identity.resolveHandle".into(),
                query: format!("handle=bob.{}", pds.handle_domain),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(res_handle.status, 200);
        let res_json: serde_json::Value = serde_json::from_slice(&res_handle.body).unwrap();
        assert_eq!(res_json["did"], bob_did);

        let repos_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.sync.listRepos".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        let repos_json: serde_json::Value = serde_json::from_slice(&repos_resp.body).unwrap();
        assert_eq!(repos_json["repos"].as_array().unwrap().len(), 2);

        // Post as owner and as bob
        let owner_post = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/api/v1/statuses".into(),
                query: String::new(),
                headers: auth_hdr(),
                body: br#"{"status":"Owner post"}"#.to_vec(),
            })
            .await;
        assert_eq!(owner_post.status, 200);

        let bob_post = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/api/v1/statuses".into(),
                query: String::new(),
                headers: auth_hdr(),
                body: br#"{"status":"Bob post","author_handle":"bob"}"#.to_vec(),
            })
            .await;
        assert_eq!(bob_post.status, 200);
        let bob_post_json: serde_json::Value = serde_json::from_slice(&bob_post.body).unwrap();
        assert_eq!(
            bob_post_json["author_handle"],
            format!("@bob@{}", pds.handle_domain)
        );

        // Outbox & listRecords & getRepo separation
        let bob_outbox = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/users/bob/outbox".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(bob_outbox.status, 200);
        let outbox_json: serde_json::Value = serde_json::from_slice(&bob_outbox.body).unwrap();
        assert_eq!(outbox_json["totalItems"], 1);
        assert_eq!(
            outbox_json["orderedItems"][0]["actor"],
            format!("https://{}/users/bob", pds.domain)
        );

        let bob_records = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.repo.listRecords".into(),
                query: format!("repo={bob_did}"),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(bob_records.status, 200);
        let rec_json: serde_json::Value = serde_json::from_slice(&bob_records.body).unwrap();
        assert_eq!(rec_json["records"].as_array().unwrap().len(), 1);
        assert_eq!(rec_json["records"][0]["value"]["text"], "Bob post");

        let bob_car = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.sync.getRepo".into(),
                query: format!("did={bob_did}"),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(bob_car.status, 200);
        assert!(!bob_car.body.is_empty());

        // NodeInfo reports 2 users
        let ni_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/nodeinfo/2.0".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        let ni_json: serde_json::Value = serde_json::from_slice(&ni_resp.body).unwrap();
        assert_eq!(ni_json["usage"]["users"]["total"], 2);

        // Remove bob
        let del_resp = pds
            .handle(HttpRequest {
                method: "DELETE".into(),
                path: "/api/admin/members/bob".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "DELETE", "/api/admin/members/bob", &[]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(del_resp.status, 200);

        // Removed member WebFinger 404s and posting as removed member fails
        let wf_after = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/.well-known/webfinger".into(),
                query: format!("resource=acct:bob@{}", pds.handle_domain),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(wf_after.status, 404);

        let bob_post_after = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/api/v1/statuses".into(),
                query: String::new(),
                headers: auth_hdr(),
                body: br#"{"status":"Nope","author_handle":"bob"}"#.to_vec(),
            })
            .await;
        assert_eq!(bob_post_after.status, 422);
    }

    #[tokio::test]
    async fn atproto_pds_sync_and_repo_endpoints_share_deterministic_commit_cid_and_tids() {
        let pds = test_pds();
        let tok = pds.admin_token.clone();
        let auth_hdr = || HashMap::from([("authorization".into(), format!("Bearer {tok}"))]);

        // Create two posts via com.atproto.repo.createRecord
        let create1 = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/xrpc/com.atproto.repo.createRecord".into(),
                query: String::new(),
                headers: auth_hdr(),
                body: serde_json::to_vec(&serde_json::json!({
                    "repo": pds.identity.did,
                    "collection": "app.bsky.feed.post",
                    "record": { "text": "First ATProto post" }
                }))
                .unwrap(),
            })
            .await;
        assert_eq!(create1.status, 200);
        let c1_json: serde_json::Value = serde_json::from_slice(&create1.body).unwrap();
        let uri1 = c1_json["uri"].as_str().unwrap().to_string();
        let rkey1 = uri1.rsplit('/').next().unwrap().to_string();
        assert!(crate::atproto::is_valid_tid(&rkey1));
        assert!(c1_json["commit"]["cid"].as_str().unwrap().starts_with("bafyrei"));
        assert!(crate::atproto::is_valid_tid(c1_json["commit"]["rev"].as_str().unwrap()));

        // Wrong collection rejected
        let bad_col = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/xrpc/com.atproto.repo.createRecord".into(),
                query: String::new(),
                headers: auth_hdr(),
                body: serde_json::to_vec(&serde_json::json!({
                    "repo": pds.identity.did,
                    "collection": "app.bsky.feed.like",
                    "record": { "text": "Wrong collection" }
                }))
                .unwrap(),
            })
            .await;
        assert_eq!(bad_col.status, 400);

        let create2 = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/xrpc/com.atproto.repo.createRecord".into(),
                query: String::new(),
                headers: auth_hdr(),
                body: serde_json::to_vec(&serde_json::json!({
                    "repo": pds.identity.did,
                    "collection": "app.bsky.feed.post",
                    "record": { "text": "Second ATProto post" }
                }))
                .unwrap(),
            })
            .await;
        assert_eq!(create2.status, 200);
        let c2_json: serde_json::Value = serde_json::from_slice(&create2.body).unwrap();
        let rkey2 = c2_json["uri"].as_str().unwrap().rsplit('/').next().unwrap().to_string();
        assert!(rkey2 > rkey1, "TIDs must be strictly monotonic");
        let latest_cid = c2_json["commit"]["cid"].as_str().unwrap().to_string();
        let latest_rev = c2_json["commit"]["rev"].as_str().unwrap().to_string();

        // describeRepo
        let desc = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.repo.describeRepo".into(),
                query: format!("repo={}", pds.identity.did),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(desc.status, 200);
        let desc_json: serde_json::Value = serde_json::from_slice(&desc.body).unwrap();
        assert_eq!(desc_json["did"], pds.identity.did);
        assert_eq!(desc_json["handleIsCorrect"], true);

        // getRecord
        let rec = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.repo.getRecord".into(),
                query: format!(
                    "repo={}&collection=app.bsky.feed.post&rkey={rkey1}",
                    pds.identity.did
                ),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(rec.status, 200);
        let rec_json: serde_json::Value = serde_json::from_slice(&rec.body).unwrap();
        assert_eq!(rec_json["value"]["text"], "First ATProto post");

        // listRecords pagination & reverse
        let page1 = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.repo.listRecords".into(),
                query: format!(
                    "repo={}&collection=app.bsky.feed.post&limit=1",
                    pds.identity.did
                ),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(page1.status, 200);
        let p1_json: serde_json::Value = serde_json::from_slice(&page1.body).unwrap();
        assert_eq!(p1_json["records"].as_array().unwrap().len(), 1);
        assert_eq!(p1_json["records"][0]["value"]["text"], "Second ATProto post");
        let cursor = p1_json["cursor"].as_str().unwrap();

        let page2 = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.repo.listRecords".into(),
                query: format!(
                    "repo={}&collection=app.bsky.feed.post&limit=1&cursor={cursor}",
                    pds.identity.did
                ),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(page2.status, 200);
        let p2_json: serde_json::Value = serde_json::from_slice(&page2.body).unwrap();
        assert_eq!(p2_json["records"].as_array().unwrap().len(), 1);
        assert_eq!(p2_json["records"][0]["value"]["text"], "First ATProto post");

        // getRepoStatus, getLatestCommit, and listRepos all agree on exact commit CID & rev
        let status_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.sync.getRepoStatus".into(),
                query: format!("did={}", pds.identity.did),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(status_resp.status, 200);
        let status_json: serde_json::Value = serde_json::from_slice(&status_resp.body).unwrap();
        assert_eq!(status_json["active"], true);
        assert_eq!(status_json["rev"], latest_rev);

        let latest_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.sync.getLatestCommit".into(),
                query: format!("did={}", pds.identity.did),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(latest_resp.status, 200);
        let latest_json: serde_json::Value = serde_json::from_slice(&latest_resp.body).unwrap();
        assert_eq!(latest_json["cid"], latest_cid);
        assert_eq!(latest_json["rev"], latest_rev);

        let repos_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.sync.listRepos".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(repos_resp.status, 200);
        let repos_json: serde_json::Value = serde_json::from_slice(&repos_resp.body).unwrap();
        assert_eq!(repos_json["repos"][0]["head"], latest_cid);
        assert_eq!(repos_json["repos"][0]["rev"], latest_rev);
    }

    #[tokio::test]
    async fn activitypub_post_activity_routes_multi_digest_and_shared_inbox_undo_follow() {
        let pds = test_pds();
        let tok = pds.admin_token.clone();
        let post = pds
            .create_post("Dereferenceable AP note".into(), None, None, "public".into())
            .unwrap();
        let post_path = post.id.strip_prefix("https://social.alice.org").unwrap();

        // GET /posts/:id with ActivityPub Accept returns Note JSON
        let note_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: post_path.into(),
                query: String::new(),
                headers: HashMap::from([("accept".into(), "application/activity+json".into())]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(note_resp.status, 200);
        let note_json: serde_json::Value = serde_json::from_slice(&note_resp.body).unwrap();
        assert_eq!(note_json["type"], "Note");
        assert_eq!(note_json["id"], post.id);

        // GET /posts/:id/activity and /activities/:id return Create activity
        let act_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: format!("{post_path}/activity"),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(act_resp.status, 200);
        let act_json: serde_json::Value = serde_json::from_slice(&act_resp.body).unwrap();
        assert_eq!(act_json["type"], "Create");

        let uuid_part = post_path.rsplit('/').next().unwrap();
        let act2_resp = pds
            .handle(HttpRequest {
                method: "GET".into(),
                path: format!("/activities/{uuid_part}"),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(act2_resp.status, 200);

        // Add member "bob", have remote actor Follow and then Undo Follow via shared /inbox
        // using lowercase multi-algorithm Digest header (sha-256=..., sha-512=...).
        let add_body = br#"{"handle":"bob","display_name":"Bob"}"#.to_vec();
        assert_eq!(
            pds.handle(HttpRequest {
                method: "POST".into(),
                path: "/api/admin/members".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "POST", "/api/admin/members", &add_body),
                body: add_body,
            })
            .await
            .status,
            200
        );

        let (remote_sk, remote_pem) = generate_rsa_2048_spki_keypair().unwrap();
        let key_id = "https://remote.example/users/carol#main-key";
        pds.state
            .write()
            .unwrap()
            .cached_actor_keys
            .insert(key_id.to_string(), CachedActorKey::RsaPem(remote_pem));

        let sign_inbox = |body: &[u8]| {
            let digest = format!(
                "sha-256={}, sha-512=AAAA",
                BASE64.encode(&Sha256::digest(body))
            );
            let date = format_http_date(unix_now());
            let host = "social.alice.org";
            let signing_str = format!(
                "(request-target): post /inbox\nhost: {host}\ndate: {date}\ndigest: {digest}"
            );
            let signer = RsaSigningKey::<Sha256>::new(remote_sk.clone());
            let sig = BASE64.encode(&signer.sign(signing_str.as_bytes()).to_bytes());
            HashMap::from([
                ("host".into(), host.into()),
                ("date".into(), date),
                ("digest".into(), digest),
                (
                    "signature".into(),
                    format!(
                        "keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig}\""
                    ),
                ),
            ])
        };

        let follow_body = br#"{"type":"Follow","actor":"https://remote.example/users/carol","object":"https://social.alice.org/users/bob"}"#.to_vec();
        let follow_resp = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/inbox".into(),
                query: String::new(),
                headers: sign_inbox(&follow_body),
                body: follow_body,
            })
            .await;
        assert_eq!(follow_resp.status, 202);
        assert!(
            pds.state
                .read()
                .unwrap()
                .members
                .get("bob")
                .unwrap()
                .followers
                .contains("https://remote.example/users/carol")
        );

        let undo_body = br#"{"type":"Undo","actor":"https://remote.example/users/carol","object":{"type":"Follow","actor":"https://remote.example/users/carol","object":"https://social.alice.org/users/bob"}}"#.to_vec();
        let undo_resp = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/inbox".into(),
                query: String::new(),
                headers: sign_inbox(&undo_body),
                body: undo_body,
            })
            .await;
        assert_eq!(undo_resp.status, 202);
        assert!(
            !pds.state
                .read()
                .unwrap()
                .members
                .get("bob")
                .unwrap()
                .followers
                .contains("https://remote.example/users/carol")
        );
    }

    #[tokio::test]
    async fn social_pds_persists_live_theme_and_blobs_across_sealed_nvme_restart() {
        let dir = std::env::temp_dir().join(format!("pds-persist-{}", uuid::Uuid::new_v4()));
        let env_theme = ThemeConfig::from_json_slice(br#"{"preset":"noir","title":"Boot Social"}"#).unwrap();
        let tok = "pds-admin-token".to_string();
        let uploaded_cid: String;

        {
            let store = SealedStoreConfig {
                retention: RetentionMode::SealedNvme,
                state_root: dir.clone(),
            };
            let pds = Arc::new(
                SocialPdsRuntime::new(
                    "social.alice.org".into(),
                    "alice.org".into(),
                    "alice".into(),
                    tok.clone(),
                    5000,
                    true,
                    store,
                    Some(env_theme.clone()),
                )
                .unwrap(),
            );
            assert_eq!(pds.state.read().unwrap().theme.title, "Boot Social");

            let theme_body = br#"{"preset":"paper","title":"Live Social Title"}"#.to_vec();
            let tr = pds
                .handle(HttpRequest {
                    method: "POST".into(),
                    path: "/api/admin/theme".into(),
                    query: String::new(),
                    headers: signed_admin_hdr(&tok, "POST", "/api/admin/theme", &theme_body),
                    body: theme_body,
                })
                .await;
            assert_eq!(tr.status, 200);

            let blob_resp = pds
                .handle(HttpRequest {
                    method: "POST".into(),
                    path: "/xrpc/com.atproto.repo.uploadBlob".into(),
                    query: String::new(),
                    headers: HashMap::from([
                        ("authorization".into(), format!("Bearer {tok}")),
                        ("content-type".into(), "image/png".into()),
                    ]),
                    body: b"\x89PNG\r\n\x1a\npersist-blob".to_vec(),
                })
                .await;
            assert_eq!(blob_resp.status, 200);
            let bj: serde_json::Value = serde_json::from_slice(&blob_resp.body).unwrap();
            uploaded_cid = bj["blob"]["ref"]["$link"].as_str().unwrap().to_string();
        }

        // Restart with same SealedNvme root and boot env_theme
        let store2 = SealedStoreConfig {
            retention: RetentionMode::SealedNvme,
            state_root: dir.clone(),
        };
        let pds2 = Arc::new(
            SocialPdsRuntime::new(
                "social.alice.org".into(),
                "alice.org".into(),
                "alice".into(),
                tok,
                5000,
                true,
                store2,
                Some(env_theme),
            )
            .unwrap(),
        );
        assert_eq!(pds2.state.read().unwrap().theme.title, "Live Social Title");

        let get_blob = pds2
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/xrpc/com.atproto.sync.getBlob".into(),
                query: format!("cid={uploaded_cid}"),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(get_blob.status, 200);
        assert_eq!(get_blob.body, b"\x89PNG\r\n\x1a\npersist-blob");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
