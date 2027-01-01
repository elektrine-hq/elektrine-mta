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


mod crypto;
mod models;

pub use models::{
    CachedActorKey, CachedRepoHead, MemberAccount, NodeNotification, PostAttachment,
    SocialIdentity, SocialPersistedState, SocialPost,
};
use crypto::*;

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
        let sev_snp_attested = crate::sev_snp::is_sev_snp_hardware_attested(&format!(
            "elektrine-social-pds-v1:{domain}"
        ));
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
            let mut changed = false;
            if saved.p256_private_pkcs8_b64.is_empty() || saved.p256_public_multibase.is_empty() {
                let (p256_pkcs8, p256_multibase) = generate_p256_keypair()?;
                saved.p256_private_pkcs8_b64 = BASE64.encode(&p256_pkcs8);
                saved.p256_public_multibase = p256_multibase;
                changed = true;
            }
            let desired_handle = sanitize_handle(&handle);
            if !desired_handle.is_empty() && saved.handle != desired_handle {
                saved.handle = desired_handle;
                changed = true;
            }
            let desired_did = format!("did:web:{handle_domain}");
            if !handle_domain.is_empty() && saved.did != desired_did {
                saved.did = desired_did;
                changed = true;
            }
            if changed {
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
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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

        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.members.insert(handle, member.clone());
        let _ = self.store.save_json("state.json", &*st, false);
        Ok(member)
    }

    pub fn remove_member(&self, raw_handle: &str) -> Result<(), String> {
        let handle = sanitize_handle(raw_handle);
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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

    pub fn owner_atproto_handle(&self) -> String {
        match sanitize_atproto_label(&self.identity.handle) {
            Some(label) => format!("{label}.{}", self.handle_domain),
            None => self.handle_domain.clone(),
        }
    }

    fn member_atproto_handle(&self, member: &MemberAccount) -> String {
        match sanitize_atproto_label(&member.handle) {
            Some(label) => format!("{label}.{}", self.handle_domain),
            None => format!("{}.{}", member.handle, self.handle_domain),
        }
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
        let owner_handle = self.owner_atproto_handle();
        let owner_domain_handle =
            sanitize_atproto_label(&self.identity.handle).map(|l| format!("{l}.{}", self.domain));
        if q.is_empty()
            || q == self.identity.did
            || q.eq_ignore_ascii_case(&owner_handle)
            || owner_domain_handle
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case(q))
            || q.eq_ignore_ascii_case(&self.handle_domain)
            || q.eq_ignore_ascii_case(&self.domain)
            || q.eq_ignore_ascii_case(&self.identity.handle)
        {
            return Some((
                self.identity.handle.clone(),
                self.identity.did.clone(),
                owner_handle,
                self.identity.p256_private_pkcs8_b64.clone(),
            ));
        }
        st.members
            .values()
            .find(|m| {
                let member_handle = self.member_atproto_handle(m);
                m.did == q
                    || m.handle.eq_ignore_ascii_case(q)
                    || member_handle.eq_ignore_ascii_case(q)
                    || format!("{}.{}", m.handle, self.handle_domain).eq_ignore_ascii_case(q)
            })
            .map(|m| {
                (
                    m.handle.clone(),
                    m.did.clone(),
                    self.member_atproto_handle(m),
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
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            if let Some(head) = st.repo_heads.get(did) {
                return Ok(head.clone());
            }
        }
        let p256_pkcs8 = BASE64
            .decode(p256_b64.as_bytes())
            .map_err(|_| "corrupt P-256 signing key".to_string())?;
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(m) = st.members.get(username) else {
                return;
            };
            (m.did.clone(), m.p256_private_pkcs8_b64.clone())
        };
        let Ok(p256_pkcs8) = BASE64.decode(p256_b64.as_bytes()) else {
            return;
        };
        let (seq, rev, since, commit_cid_bytes, car_bytes) = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
            let mut ring = self.firehose_ring.write().unwrap_or_else(|e| e.into_inner());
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
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
                let ring = self.firehose_ring.read().unwrap_or_else(|e| e.into_inner());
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

    /// Validates that a candidate ActivityPub inbox URL is HTTPS, passes SSRF URL
    /// policy (no private/loopback/link-local/metadata IP literals or disallowed
    /// hosts/ports), and belongs strictly to `expected_host` (preventing cross-host
    /// inbox SSRF).
    pub(crate) fn validate_same_host_inbox_url(
        candidate: &str,
        expected_host: &str,
    ) -> Result<String, String> {
        let parsed = parse_https_url(candidate)?;
        if !parsed.host.eq_ignore_ascii_case(expected_host) {
            return Err("cross-host inbox URL disallowed".to_string());
        }
        Ok(candidate.trim().to_string())
    }

    /// Extracts and validates same-host `(inbox, sharedInbox)` URLs from a remote
    /// ActivityPub actor document. Rejects cross-host, non-HTTPS, or private/reserved
    /// inbox targets instead of allowing an attacker's actor JSON to redirect POSTs
    /// to another host or internal address.
    pub(crate) fn extract_validated_actor_inboxes(
        actor_uri: &str,
        doc: &serde_json::Value,
    ) -> Result<(String, Option<String>), String> {
        let trimmed = actor_uri.trim().trim_end_matches('/');
        let actor_parsed = parse_https_url(trimmed)?;
        if let Some(doc_id) = doc["id"].as_str() {
            let id_parsed = parse_https_url(doc_id)?;
            if !id_parsed.host.eq_ignore_ascii_case(&actor_parsed.host) {
                return Err("actor document id host mismatch".to_string());
            }
        }
        let inbox = match doc["inbox"].as_str() {
            Some(raw_inbox) => Self::validate_same_host_inbox_url(raw_inbox, &actor_parsed.host)?,
            None => format!("{trimmed}/inbox"),
        };
        let shared = match doc["endpoints"]["sharedInbox"].as_str() {
            Some(raw_shared) => {
                Self::validate_same_host_inbox_url(raw_shared, &actor_parsed.host).ok()
            }
            None => None,
        };
        Ok((inbox, shared))
    }

    /// Extracts a same-host actor URI (`attributedTo` or `actor`) from a remote
    /// ActivityPub object document so `like` and `announce` interactions can resolve
    /// the author's real inbox without cross-host SSRF.
    pub(crate) fn extract_object_actor_uri(
        object_uri: &str,
        doc: &serde_json::Value,
    ) -> Result<(String, String), String> {
        let trimmed = object_uri.trim();
        let obj_parsed = parse_https_url(trimmed)?;
        let canonical_id = if let Some(doc_id) = doc["id"].as_str() {
            let id_parsed = parse_https_url(doc_id)?;
            if !id_parsed.host.eq_ignore_ascii_case(&obj_parsed.host) {
                return Err("object document id host mismatch".to_string());
            }
            doc_id.trim().to_string()
        } else {
            trimmed.to_string()
        };

        let extract_uri = |val: &serde_json::Value| -> Option<String> {
            if let Some(s) = val.as_str() {
                return Some(s.trim().to_string());
            }
            if let Some(obj) = val.as_object() {
                if let Some(s) = obj.get("id").and_then(|v| v.as_str()) {
                    return Some(s.trim().to_string());
                }
                if let Some(s) = obj.get("href").and_then(|v| v.as_str()) {
                    return Some(s.trim().to_string());
                }
            }
            if let Some(arr) = val.as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        return Some(s.trim().to_string());
                    }
                    if let Some(s) = item.get("id").and_then(|v| v.as_str()) {
                        return Some(s.trim().to_string());
                    }
                    if let Some(s) = item.get("href").and_then(|v| v.as_str()) {
                        return Some(s.trim().to_string());
                    }
                }
            }
            None
        };

        let raw_actor = extract_uri(&doc["attributedTo"])
            .or_else(|| extract_uri(&doc["actor"]))
            .ok_or_else(|| "object missing attributedTo actor".to_string())?;
        let actor_uri = Self::validate_same_host_inbox_url(&raw_actor, &obj_parsed.host)?;
        Ok((canonical_id, actor_uri))
    }

    /// Resolves `(canonical_target, target_inbox)` for outbound `POST /api/admin/interact`
    /// actions using SSRF-safe HTTPS fetches instead of guessing `<target>/inbox`.
    pub(crate) async fn resolve_interaction_target(
        &self,
        action: &str,
        target: &str,
    ) -> Result<(String, String), String> {
        let trimmed = target.trim();
        let parsed = parse_https_url(trimmed)?;
        crate::ssrf::resolve_and_validate_host(&parsed.host).await?;

        match action {
            "like" | "announce" | "boost" => {
                let resp = safe_https_get_same_host(
                    trimmed,
                    "application/activity+json, application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\", application/json",
                    256 * 1024,
                )
                .await?;
                if resp.status != 200 {
                    return Err(format!("remote object returned HTTP {}", resp.status));
                }
                let doc: serde_json::Value = serde_json::from_slice(&resp.body)
                    .map_err(|_| "remote object returned invalid JSON".to_string())?;
                let (canonical_id, actor_uri) = Self::extract_object_actor_uri(trimmed, &doc)?;
                let inbox = self
                    .resolve_remote_actor_inbox(&actor_uri, true)
                    .await
                    .ok_or_else(|| "could not resolve remote author inbox".to_string())?;
                Ok((canonical_id, inbox))
            }
            "follow" | "unfollow" => {
                let resp = safe_https_get_same_host(
                    trimmed,
                    "application/activity+json, application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\", application/json",
                    256 * 1024,
                )
                .await?;
                if resp.status != 200 {
                    return Err(format!("remote actor returned HTTP {}", resp.status));
                }
                let doc: serde_json::Value = serde_json::from_slice(&resp.body)
                    .map_err(|_| "remote actor returned invalid JSON".to_string())?;
                let canonical_id = if let Some(doc_id) = doc["id"].as_str() {
                    Self::validate_same_host_inbox_url(doc_id, &parsed.host)?
                } else {
                    trimmed.to_string()
                };
                let (inbox, _shared) = Self::extract_validated_actor_inboxes(trimmed, &doc)?;
                Ok((canonical_id, inbox))
            }
            _ => Err("invalid_action".to_string()),
        }
    }

    pub async fn resolve_remote_actor_inbox(
        &self,
        actor_uri: &str,
        prefer_shared: bool,
    ) -> Option<String> {
        let trimmed = actor_uri.trim().trim_end_matches('/');
        let actor_parsed = parse_https_url(trimmed).ok()?;

        // DNS rebinding & SSRF pre-check: ensure the actor host resolves strictly to
        // public unicast IPs before returning cached or fallback inbox URLs.
        if crate::ssrf::resolve_and_validate_host(&actor_parsed.host)
            .await
            .is_err()
        {
            return None;
        }

        let cached = self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .cached_actor_inboxes
            .get(trimmed)
            .cloned();
        if let Some((inbox, shared)) = cached {
            let valid_inbox = Self::validate_same_host_inbox_url(&inbox, &actor_parsed.host).ok()?;
            let valid_shared = shared
                .as_deref()
                .and_then(|s| Self::validate_same_host_inbox_url(s, &actor_parsed.host).ok());
            return Some(if prefer_shared {
                valid_shared.unwrap_or(valid_inbox)
            } else {
                valid_inbox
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
        let (inbox, shared) = Self::extract_validated_actor_inboxes(trimmed, &doc).ok()?;
        {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
                let st = rt.state.read().unwrap_or_else(|e| e.into_inner());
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
                let Some(actor_host) = extract_host_from_https(&follower_actor) else {
                    continue;
                };
                if blocked.contains(&actor_host) {
                    continue;
                }
                let Some(inbox) = rt.resolve_remote_actor_inbox(&follower_actor, true).await else {
                    continue;
                };
                let Some(inbox_host) = extract_host_from_https(&inbox) else {
                    continue;
                };
                if blocked.contains(&inbox_host) {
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
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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

    fn build_owner_did_document(&self) -> serde_json::Value {
        serde_json::json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1"
            ],
            "id": self.identity.did,
            "alsoKnownAs": [format!("at://{}", self.owner_atproto_handle())],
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
    }

    fn build_member_did_document(&self, member: &MemberAccount) -> serde_json::Value {
        serde_json::json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1"
            ],
            "id": member.did,
            "alsoKnownAs": [format!("at://{}", self.member_atproto_handle(member))],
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
            .unwrap_or_else(|e| e.into_inner())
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
        if self.state.read().unwrap_or_else(|e| e.into_inner()).blocked_domains.contains(&origin_host) {
            return Err("origin domain is defederated".to_string());
        }

        // 5. Read-only replay check (do not mutate cache before signature verifies).
        let rkey = format!("{key_id}|{date_hdr}|{digest_hdr}");
        {
            let now = unix_now();
            let cache = self.replay_cache.read().unwrap_or_else(|e| e.into_inner());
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
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            if st.cached_actor_keys.len() < 4096 || st.cached_actor_keys.contains_key(key_id) {
                st.cached_actor_keys.insert(key_id.to_string(), actor_key);
            }
        }
        {
            let now = unix_now();
            let mut cache = self.replay_cache.write().unwrap_or_else(|e| e.into_inner());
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
            let blocked = rt.state.read().unwrap_or_else(|e| e.into_inner()).blocked_domains.clone();
            let Some(host) = extract_host_from_https(&trimmed) else {
                return;
            };
            if blocked.contains(&host) {
                return;
            }
            let Some(inbox) = rt.resolve_remote_actor_inbox(&trimmed, false).await else {
                return;
            };
            let Some(host) = extract_host_from_https(&inbox) else {
                return;
            };
            if blocked.contains(&host) {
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
                let st = rt.state.read().unwrap_or_else(|e| e.into_inner());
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
                let Some(host) = extract_host_from_https(&follower_actor) else {
                    continue;
                };
                if blocked.contains(&host) {
                    continue;
                }
                let Some(inbox) = rt.resolve_remote_actor_inbox(&follower_actor, true).await else {
                    continue;
                };
                let Some(host) = extract_host_from_https(&inbox) else {
                    continue;
                };
                if blocked.contains(&host) {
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                            HttpResponse::json(200, &self.build_owner_did_document())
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                    } else if self.state.read().unwrap_or_else(|e| e.into_inner()).members.contains_key(h) {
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
                                        || self.state.read().unwrap_or_else(|e| e.into_inner()).members.contains_key(h)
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
                                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
                                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
            ("GET", "/.well-known/did.json") => {
                HttpResponse::json(200, &self.build_owner_did_document())
            }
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
                let owner_handle = self.owner_atproto_handle();
                let owner_domain_handle = sanitize_atproto_label(&self.identity.handle)
                    .map(|l| format!("{l}.{}", self.domain));
                if handle == owner_handle
                    || owner_domain_handle.as_deref() == Some(handle.as_str())
                    || handle == self.handle_domain
                    || handle == self.domain
                {
                    return HttpResponse::json(200, &serde_json::json!({"did": self.identity.did}));
                }
                let suffix_a = format!(".{}", self.handle_domain);
                let suffix_b = format!(".{}", self.domain);
                let maybe_user = handle
                    .strip_suffix(&suffix_a)
                    .or_else(|| handle.strip_suffix(&suffix_b));
                if let Some(u) = maybe_user {
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                    if let Some(m) = st.members.get(u).or_else(|| {
                        st.members
                            .values()
                            .find(|m| sanitize_atproto_label(&m.handle).as_deref() == Some(u))
                    }) {
                        return HttpResponse::json(200, &serde_json::json!({"did": m.did}));
                    }
                }
                HttpResponse::json(400, &serde_json::json!({"error": "InvalidRequest"}))
            }
            ("GET", "/xrpc/com.atproto.repo.describeRepo") => {
                let repo_param = req.query_param("repo").unwrap_or_default();
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                let Some((target_user, target_did, target_handle_fqdn, _)) =
                    self.resolve_repo_target(&st, &repo_param)
                else {
                    return HttpResponse::json(400, &serde_json::json!({"error": "RepoNotFound"}));
                };
                let did_doc = if target_user == self.identity.handle {
                    self.build_owner_did_document()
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let mut blobs = self.blobs.write().unwrap_or_else(|e| e.into_inner());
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
                let blobs = self.blobs.read().unwrap_or_else(|e| e.into_inner());
                match blobs.get(&cid) {
                    Some((mime, bytes)) => HttpResponse::text(200, mime, bytes.clone())
                        .with_header("Content-Security-Policy", "default-src 'none'; sandbox")
                        .with_header("Content-Disposition", "attachment"),
                    None => HttpResponse::json(404, &serde_json::json!({"error": "BlobNotFound"})),
                }
            }
            // -- Mastodon Client API subset ------------------------------------
            ("GET", "/api/v1/instance") => {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                if !matches!(action, "follow" | "unfollow" | "like" | "announce" | "boost") {
                    return HttpResponse::json(
                        422,
                        &serde_json::json!({"ok": false, "error": "invalid_action"}),
                    );
                }
                let raw_target = parsed["target"]
                    .as_str()
                    .or_else(|| parsed["object"].as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let target_parsed = match parse_https_url(&raw_target) {
                    Ok(p) => p,
                    Err(_) => {
                        return HttpResponse::json(
                            422,
                            &serde_json::json!({"ok": false, "error": "invalid_target_url"}),
                        );
                    }
                };
                let (target, inbox) = match parsed["inbox"]
                    .as_str()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    Some(explicit_inbox) => {
                        match Self::validate_same_host_inbox_url(explicit_inbox, &target_parsed.host)
                        {
                            Ok(valid_inbox) => (raw_target, valid_inbox),
                            Err(e) => {
                                return HttpResponse::json(
                                    422,
                                    &serde_json::json!({"ok": false, "error": "invalid_inbox_url", "detail": e}),
                                );
                            }
                        }
                    }
                    None => match self.resolve_interaction_target(action, &raw_target).await {
                        Ok(resolved) => resolved,
                        Err(e) => {
                            return HttpResponse::json(
                                422,
                                &serde_json::json!({"ok": false, "error": "inbox_resolution_failed", "detail": e}),
                            );
                        }
                    },
                };
                let actor_uri = format!("https://{}{}", self.domain, actor_path);
                let act_id = format!("https://{}/activities/{}", self.domain, uuid::Uuid::new_v4());
                let activity = match action {
                    "follow" => {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
                    _ => unreachable!(),
                };
                let body = serde_json::to_vec(&activity).unwrap_or_default();
                let rt = Arc::clone(self);
                let delivery_inbox = inbox.clone();
                tokio::spawn(async move {
                    if let Ok(headers) = rt.sign_outbound_activity_headers(&delivery_inbox, &body) {
                        let _ = safe_https_post(&delivery_inbox, "application/activity+json", &headers, &body).await;
                    }
                });
                HttpResponse::json(202, &serde_json::json!({"ok": true, "inbox": inbox, "activity": activity}))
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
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
                let mut reboot_required_fields: Vec<&str> = Vec::new();
                if let Some(req_handle) = parsed
                    .get("handle")
                    .and_then(|v| v.as_str())
                    .map(sanitize_handle)
                    .filter(|h| !h.is_empty())
                    && req_handle != self.identity.handle
                {
                    reboot_required_fields.push("handle");
                }
                if let Some(req_handle_domain) = parsed
                    .get("handle_domain")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                    .filter(|s| is_valid_domain_entry(s))
                    && req_handle_domain != self.handle_domain
                {
                    reboot_required_fields.push("handle_domain");
                }
                let reboot_required = !reboot_required_fields.is_empty();
                let _ = self.store.save_json("state.json", &*st, false);
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "char_limit": st.char_limit,
                        "blocked_domains": st.blocked_domains,
                        "handle": self.identity.handle,
                        "handle_domain": self.handle_domain,
                        "reboot_required": reboot_required,
                        "reboot_required_fields": reboot_required_fields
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                    let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                    return HttpResponse::activity_json(200, &self.build_actor_document(&st));
                }
                HttpResponse::redirect(302, &self.profile_url)
            }
            _ => HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"})),
        }
    }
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
mod tests;

#[cfg(test)]
mod lock_poison_tests {
    use super::*;

    #[tokio::test]
    async fn l4_social_pds_recovers_from_poisoned_rwlock_without_panicking() {
        let dir = std::env::temp_dir().join(format!("social-pds-poison-{}", uuid::Uuid::new_v4()));
        let store = SealedStoreConfig {
            retention: RetentionMode::RamOnly,
            state_root: dir,
        };
        let rt = Arc::new(
            SocialPdsRuntime::new(
                "social.guild.test".to_string(),
                "social.guild.test".to_string(),
                "me".to_string(),
                "adm-secret-12345".to_string(),
                5000,
                true,
                store,
                None,
            )
            .unwrap(),
        );
        let rt_poison = Arc::clone(&rt);
        let _ = std::thread::spawn(move || {
            let _guard = rt_poison.state.write().unwrap();
            panic!("intentional poison for regression test");
        })
        .join();
        assert!(rt.state.read().is_err());

        let resp = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/health".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(resp.status, 200);
    }
}
