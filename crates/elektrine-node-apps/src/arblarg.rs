//! Self-hosted Arblarg 1.0 Federation Node (`arblarg_node`).
//!
//! - Exact Arblarg 1.0 event envelope schema (`external/arblarg/schemas/v1/envelope.json`)
//! - Signed discovery (`/.well-known/_arblarg`, `/.well-known/_arblarg/1.0`)
//! - Remote peer discovery + key-continuity state machine (`trusted` / `rotated`
//!   / `replaced` quarantine per Section 4.5 of `docs/arblarg-1.0.md`)
//! - Real RFC 6455 WebSocket `/_arblarg/session` (`arblarg.session.v1`) and
//!   live browser chat WebSocket (`/_arblarg/client-ws`) via `broadcast`
//! - Real RFC 5389 UDP STUN Binding responder on `UDP :3478` when
//!   `ARBLARG_VOICE_RELAY=true`
//! - Dual RAM-only ring buffer vs `uki-seal` `ELKRAW01` persistence

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::broadcast;
use tokio::time::timeout;

use crate::arblarg_web_ui::{ARBLARG_CHAT_CSS, ARBLARG_CHAT_JS};
use crate::http::{HttpRequest, HttpResponse, serve_with_ws};
use crate::ssrf::safe_https_get_same_host;
use crate::storage::{RetentionMode, SealedStoreConfig, encrypt_export_snapshot};
use crate::theme::ThemeConfig;
use crate::timefmt::{format_rfc3339, unix_now};
use crate::ws::{
    WsMessage, WsReader, send_upgrade_response, write_ws_close_to, write_ws_ping_to,
    write_ws_pong_to, write_ws_text_to,
};

const MAX_REPLAY_IDS: usize = 4096;
const MAX_CLOCK_SKEW_SECS: i64 = 300;
const MAX_EVENT_BODY_BYTES: usize = 4096;
const MAX_LOCAL_MEMBERS: usize = 4096;
const GUEST_MSG_WINDOW_SECS: u64 = 10;
const GUEST_MSG_MAX_IN_WINDOW: usize = 8;
const GUEST_REG_WINDOW_SECS: u64 = 60;
const GUEST_REG_MAX_IN_WINDOW: usize = 20;
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArblargIdentity {
    pub key_id: String,
    pub secret_key_b64: String,
    pub public_key_b64: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArblargChannel {
    pub id: String,
    pub name: String,
    pub topic: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub allowed_actors: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerTrustState {
    Trusted,
    Rotated,
    QuarantinedReplaced,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerTrustRecord {
    pub domain: String,
    pub keys: BTreeMap<String, String>, // key_id -> base64url Ed25519 pubkey
    pub state: PeerTrustState,
    pub updated_at: u64,
}

/// Normative Arblarg 1.0 Durable Event Envelope (`external/arblarg/schemas/v1/envelope.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArblargEventEnvelope {
    pub protocol: String,
    pub protocol_id: String,
    pub protocol_version: String,
    pub event_type: String,
    pub event_id: String,
    pub origin_domain: String,
    pub stream_id: String,
    pub sequence: u64,
    pub sent_at: String,
    pub idempotency_key: String,
    pub payload: serde_json::Value,
    pub signature: ArblargSignature,
    #[serde(skip)]
    pub created_ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArblargSignature {
    pub algorithm: String,
    pub key_id: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArblargLocalMember {
    pub handle: String,
    pub token_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_b64: Option<String>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArblargPersistedState {
    pub theme: ThemeConfig,
    pub server_id: String,
    pub server_name: String,
    pub invite_code: String,
    pub channels: Vec<ArblargChannel>,
    pub events: Vec<ArblargEventEnvelope>,
    pub next_seq: u64,
    pub peers: BTreeMap<String, PeerTrustRecord>,
    #[serde(default)]
    pub invite_only: bool,
    #[serde(default)]
    pub banned_users: BTreeSet<String>,
    #[serde(default)]
    pub moderators: BTreeSet<String>,
    #[serde(default)]
    pub local_members: BTreeMap<String, ArblargLocalMember>,
    #[serde(default = "default_arblarg_retention_hours")]
    pub retention_hours: u64,
    #[serde(default)]
    pub blocked_domains: BTreeSet<String>,
}

fn default_arblarg_retention_hours() -> u64 {
    24
}

pub struct ArblargRuntime {
    pub domain: String,
    pub admin_token: String,
    pub retention: RetentionMode,
    pub persistent_identity: bool,
    pub voice_relay: bool,
    pub voice_port: u16,
    pub max_ring_events: usize,
    pub retention_hours: u64,
    pub sev_snp_attested: bool,
    pub started_at: u64,
    pub store: SealedStoreConfig,
    pub identity: ArblargIdentity,
    pub state: RwLock<ArblargPersistedState>,
    pub replay_cache: RwLock<HashMap<String, u64>>,
    pub guest_rate_limits: RwLock<HashMap<String, VecDeque<u64>>>,
    pub live_tx: broadcast::Sender<String>,
}

impl ArblargRuntime {
    pub fn from_env() -> Result<Self, String> {
        let domain = std::env::var("ARBLARG_DOMAIN")
            .or_else(|_| std::env::var("NODE_HOSTNAME"))
            .unwrap_or_else(|_| "chat.localhost".to_string())
            .trim()
            .to_ascii_lowercase();
        let admin_token = std::env::var("ARBLARG_ADMIN_TOKEN")
            .or_else(|_| std::env::var("NODE_API_KEY"))
            .unwrap_or_default();
        let store = SealedStoreConfig::from_env("arblarg");
        let persistent_identity = env_bool("ARBLARG_PERSISTENT_IDENTITY", true);
        let voice_relay = env_bool("ARBLARG_VOICE_RELAY", false);
        let voice_port = std::env::var("ARBLARG_VOICE_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(3478);
        let max_ring_events = std::env::var("ARBLARG_MAX_RING_EVENTS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(10_000)
            .clamp(100, 100_000);
        let retention_hours = std::env::var("ARBLARG_RETENTION_HOURS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(24)
            .clamp(1, 8760);
        let sev_snp_attested = crate::sev_snp::is_sev_snp_hardware_attested(&format!(
            "elektrine-arblarg-v1:{domain}"
        ));

        let env_theme = ThemeConfig::from_env();

        Self::new(
            domain,
            admin_token,
            store,
            persistent_identity,
            voice_relay,
            voice_port,
            max_ring_events,
            retention_hours,
            sev_snp_attested,
            env_theme,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        domain: String,
        admin_token: String,
        store: SealedStoreConfig,
        persistent_identity: bool,
        voice_relay: bool,
        voice_port: u16,
        max_ring_events: usize,
        retention_hours: u64,
        sev_snp_attested: bool,
        env_theme: Option<ThemeConfig>,
    ) -> Result<Self, String> {
        let retention = store.retention;
        let identity = if let Some(saved) = store.load_json::<ArblargIdentity>("identity.json")
            && (retention == RetentionMode::SealedNvme || persistent_identity)
        {
            saved
        } else {
            let generated = generate_identity(&domain)?;
            if retention == RetentionMode::SealedNvme || persistent_identity {
                let _ = store.save_json("identity.json", &generated, true);
            }
            generated
        };

        let mut persisted = if retention == RetentionMode::SealedNvme {
            store.load_json::<ArblargPersistedState>("state.json")
        } else {
            None
        }
        .unwrap_or_else(|| {
            let mut theme = env_theme
                .clone()
                .unwrap_or_else(|| ThemeConfig::for_preset("minimal"));
            if theme.title == "Sovereign Node" {
                theme.title = format!("{domain} Chat");
            }
            ArblargPersistedState {
                theme: theme.sanitized(),
                server_id: format!("srv-{}", &uuid::Uuid::new_v4().to_string()[..8]),
                server_name: domain.clone(),
                invite_code: uuid::Uuid::new_v4().to_string()[..12].to_string(),
                channels: vec![
                    ArblargChannel {
                        id: "general".to_string(),
                        name: "general".to_string(),
                        topic: "Federated Arblarg 1.0 lobby".to_string(),
                        private: false,
                        allowed_actors: BTreeSet::new(),
                    },
                    ArblargChannel {
                        id: "ops".to_string(),
                        name: "ops".to_string(),
                        topic: "Node governance & moderation".to_string(),
                        private: false,
                        allowed_actors: BTreeSet::new(),
                    },
                ],
                events: Vec::new(),
                next_seq: 1,
                peers: BTreeMap::new(),
                invite_only: false,
                banned_users: BTreeSet::new(),
                moderators: BTreeSet::new(),
                local_members: BTreeMap::new(),
                retention_hours: retention_hours.clamp(1, 8760),
                blocked_domains: parse_env_blocked_domains("ARBLARG_BLOCKED_DOMAINS"),
            }
        });

        if persisted.retention_hours == 0 {
            persisted.retention_hours = retention_hours.clamp(1, 8760);
        }

        let (live_tx, _) = broadcast::channel(256);

        Ok(Self {
            domain,
            admin_token,
            retention,
            persistent_identity,
            voice_relay,
            voice_port,
            max_ring_events,
            retention_hours,
            sev_snp_attested,
            started_at: unix_now(),
            store,
            identity,
            state: RwLock::new(persisted),
            replay_cache: RwLock::new(HashMap::new()),
            guest_rate_limits: RwLock::new(HashMap::new()),
            live_tx,
        })
    }

    pub fn signing_key(&self) -> Result<SigningKey, String> {
        let bytes = BASE64URL_NOPAD
            .decode(self.identity.secret_key_b64.as_bytes())
            .map_err(|_| "corrupt identity secret key".to_string())?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "invalid identity secret key length".to_string())?;
        Ok(SigningKey::from_bytes(&arr))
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

    pub fn is_actor_banned(&self, actor: &str) -> bool {
        let normalized = Self::normalize_actor_id(actor);
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.banned_users.contains(&normalized)
    }

    fn normalize_actor_id(actor: &str) -> String {
        actor.trim().trim_start_matches('@').to_ascii_lowercase()
    }

    /// Extracts the explicit domain from a federated actor identifier.
    /// Accepts `user@domain`, `@user@domain`, or `https://domain/...`.
    /// Domainless actor strings (such as `"alice"` or `"@alice"`) return `None`.
    fn extract_federated_actor_domain(actor: &str) -> Option<String> {
        let trimmed = actor.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return None;
        }
        if let Some(rest) = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("HTTPS://"))
        {
            let without_frag = rest.split('#').next().unwrap_or(rest);
            let (authority, path_rest) = without_frag.split_once('/')?;
            if path_rest.is_empty() || authority.is_empty() || authority.contains('@') {
                return None;
            }
            let host = authority
                .split(':')
                .next()
                .unwrap_or("")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if is_valid_rfc1035_hostname(&host) {
                return Some(host);
            }
            return None;
        }
        if trimmed.contains("://") {
            return None;
        }
        let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
        let (local, domain_raw) = stripped.split_once('@')?;
        if local.is_empty() || domain_raw.contains('@') {
            return None;
        }
        let domain = domain_raw.trim_end_matches('.').to_ascii_lowercase();
        if is_valid_rfc1035_hostname(&domain) {
            Some(domain)
        } else {
            None
        }
    }

    fn authorize_federated_event(
        &self,
        peer_domain: &str,
        room_id: &str,
        actor: &str,
    ) -> Result<(), (u16, &'static str)> {
        let norm_peer = peer_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let Some(actor_domain) = Self::extract_federated_actor_domain(actor) else {
            return Err((403, "actor_domain_required"));
        };
        if !actor_domain.eq_ignore_ascii_case(&norm_peer) {
            return Err((403, "actor_domain_mismatch"));
        }
        let norm_actor = Self::normalize_actor_id(actor);
        let norm_room = normalize_channel_id(room_id);
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        if st.blocked_domains.contains(&norm_peer) {
            return Err((403, "blocked_domain"));
        }
        if st.invite_only {
            let explicitly_peered = st
                .peers
                .get(&norm_peer)
                .is_some_and(|rec| rec.state != PeerTrustState::QuarantinedReplaced);
            if !explicitly_peered {
                return Err((403, "invite_only_peer_required"));
            }
        }
        if st.banned_users.contains(&norm_actor) {
            return Err((403, "actor_banned"));
        }
        match st.channels.iter().find(|c| c.id == norm_room) {
            None => Err((404, "channel_not_found")),
            Some(ch) if ch.private => {
                if ch.allowed_actors.contains(&norm_actor) || st.moderators.contains(&norm_actor) {
                    Ok(())
                } else {
                    Err((403, "private_channel"))
                }
            }
            Some(_) => Ok(()),
        }
    }

    pub fn discovery_document(&self) -> serde_json::Value {
        let base = format!("https://{}", self.domain);
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut unsigned = serde_json::json!({
            "protocol": "arblarg",
            "protocol_id": "arblarg",
            "default_protocol_version": "1.0",
            "protocol_versions": ["1.0"],
            "default_protocol_label": "arblarg/1.0",
            "domain": self.domain,
            "identity": {
                "algorithm": "ed25519",
                "current_key_id": self.identity.key_id,
                "keys": [{
                    "id": self.identity.key_id,
                    "key_id": self.identity.key_id,
                    "algorithm": "ed25519",
                    "public_key": self.identity.public_key_b64,
                    "created_at": format_rfc3339(self.identity.created_at)
                }]
            },
            "endpoints": {
                "well_known": format!("{base}/.well-known/_arblarg"),
                "well_known_versioned": format!("{base}/.well-known/_arblarg/1.0"),
                "profiles": format!("{base}/_arblarg/profiles"),
                "events": format!("{base}/_arblarg/events"),
                "events_batch": format!("{base}/_arblarg/events/batch"),
                "ephemeral": format!("{base}/_arblarg/ephemeral"),
                "sync": format!("{base}/_arblarg/sync"),
                "stream_events": format!("{base}/_arblarg/streams/events"),
                "session_websocket": format!("wss://{}/_arblarg/session", self.domain),
                "public_servers": format!("{base}/_arblarg/servers"),
                "snapshot_template": format!("{base}/_arblarg/servers/{{server_id}}/snapshot")
            },
            "features": {
                "retention_mode": self.retention.as_str(),
                "retention_hours": state.retention_hours,
                "persistent_identity": self.persistent_identity,
                "voice_relay": self.voice_relay,
                "stun_endpoint": if self.voice_relay { Some(format!("stun:{}:{}", self.domain, self.voice_port)) } else { None },
                "sev_snp_attested": self.sev_snp_attested,
                "theme": {
                    "preset": state.theme.preset,
                    "title": state.theme.title,
                    "tagline": state.theme.tagline,
                    "accent_color": state.theme.accent_color,
                    "background_color": state.theme.background_color,
                    "surface_color": state.theme.surface_color,
                    "text_color": state.theme.text_color,
                    "font_family": state.theme.font_family,
                    "radius": state.theme.radius,
                    "color_scheme": state.theme.color_scheme,
                    "custom_emoji_count": state.theme.custom_emoji.len()
                }
            }
        });
        let sig = self
            .signing_key()
            .ok()
            .map(|sk| {
                let canonical = canonical_json(&unsigned);
                BASE64URL_NOPAD.encode(&sk.sign(canonical.as_bytes()).to_bytes())
            })
            .unwrap_or_default();
        unsigned["signature"] = serde_json::json!({
            "key_id": self.identity.key_id,
            "algorithm": "ed25519",
            "value": sig
        });
        unsigned
    }

    /// Applies Arblarg 1.0 Section 4.5 key continuity rules (`trusted`,
    /// `rotated` when overlapping key material exists, `quarantined_replaced`
    /// when a known peer replaces keys with zero overlap).
    pub fn apply_peer_discovery_keys(
        &self,
        domain: &str,
        discovered_keys: BTreeMap<String, String>,
    ) -> Result<PeerTrustState, String> {
        if discovered_keys.is_empty() {
            return Err("peer discovery returned zero valid keys".to_string());
        }
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        let existing_opt = st.peers.get(domain).cloned();
        let next_state = match existing_opt {
            None => PeerTrustState::Trusted,
            Some(existing) if existing.state == PeerTrustState::QuarantinedReplaced => {
                return Err("peer is quarantined pending manual approval".to_string());
            }
            Some(existing) => {
                let old_set: BTreeSet<&String> = existing.keys.values().collect();
                let new_set: BTreeSet<&String> = discovered_keys.values().collect();
                if old_set == new_set {
                    PeerTrustState::Trusted
                } else if !old_set.is_disjoint(&new_set) {
                    PeerTrustState::Rotated
                } else {
                    st.peers.insert(
                        domain.to_string(),
                        PeerTrustRecord {
                            domain: domain.to_string(),
                            keys: existing.keys,
                            state: PeerTrustState::QuarantinedReplaced,
                            updated_at: unix_now(),
                        },
                    );
                    let _ = self.store.save_json("state.json", &*st, false);
                    return Err("peer replaced keys without overlap; quarantined".to_string());
                }
            }
        };

        st.peers.insert(
            domain.to_string(),
            PeerTrustRecord {
                domain: domain.to_string(),
                keys: discovered_keys,
                state: next_state.clone(),
                updated_at: unix_now(),
            },
        );
        let _ = self.store.save_json("state.json", &*st, false);
        Ok(next_state)
    }

    /// Resolves a peer's Ed25519 verifying key from local trust store or live
    /// SSRF-guarded same-host `/.well-known/_arblarg/1.0` discovery (including
    /// re-fetching on unknown `key_id` for existing non-quarantined peers so
    /// overlapping key rotations work per Section 4.5). Returns `(vk, discovered_keys)`
    /// so newly discovered keys are persisted only after request signature verification succeeds.
    pub async fn resolve_peer_key(
        &self,
        domain: &str,
        key_id: &str,
    ) -> Result<(VerifyingKey, Option<BTreeMap<String, String>>), String> {
        let (existing_peer, invite_only) = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            (st.peers.get(domain).cloned(), st.invite_only)
        };
        if let Some(rec) = existing_peer {
            if rec.state == PeerTrustState::QuarantinedReplaced {
                return Err("peer is quarantined".to_string());
            }
            if let Some(pk_b64) = rec.keys.get(key_id) {
                return Ok((decode_ed25519_pubkey(pk_b64)?, None));
            }
            // Unknown key_id for a known trusted/rotated peer: fall through to
            // re-fetch discovery so overlapping key rotations succeed while
            // zero-overlap replacements are quarantined by apply_peer_discovery_keys.
        } else if invite_only {
            return Err("invite_only: unknown peer domain rejected".to_string());
        }

        let url = format!("https://{domain}/.well-known/_arblarg/1.0");
        let resp = safe_https_get_same_host(&url, "application/json", 128 * 1024).await?;
        if resp.status != 200 {
            return Err(format!("peer discovery HTTP {}", resp.status));
        }
        let doc: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|_| "invalid peer discovery JSON".to_string())?;
        let keys = parse_and_verify_peer_discovery(&doc, domain)?;
        let pk_b64 = keys
            .get(key_id)
            .ok_or_else(|| "key_id not present in peer discovery".to_string())?;
        Ok((decode_ed25519_pubkey(pk_b64)?, Some(keys)))
    }

    pub async fn verify_federation_request(&self, req: &HttpRequest) -> Result<String, String> {
        let domain = req
            .header("x-arblarg-domain")
            .ok_or_else(|| "missing x-arblarg-domain".to_string())?
            .trim()
            .to_ascii_lowercase();
        if !is_valid_rfc1035_hostname(&domain) {
            return Err("invalid x-arblarg-domain".to_string());
        }
        let key_id = req
            .header("x-arblarg-key-id")
            .ok_or_else(|| "missing x-arblarg-key-id".to_string())?;
        let ts_raw = req
            .header("x-arblarg-timestamp")
            .ok_or_else(|| "missing x-arblarg-timestamp".to_string())?;
        let digest_hdr = req
            .header("x-arblarg-content-digest")
            .ok_or_else(|| "missing x-arblarg-content-digest".to_string())?;
        let request_id = req
            .header("x-arblarg-request-id")
            .ok_or_else(|| "missing x-arblarg-request-id".to_string())?;
        let sig_b64 = req
            .header("x-arblarg-signature")
            .ok_or_else(|| "missing x-arblarg-signature".to_string())?;

        let ts: i64 = ts_raw
            .parse()
            .map_err(|_| "invalid x-arblarg-timestamp".to_string())?;
        let now = unix_now() as i64;
        if now.abs_diff(ts) > MAX_CLOCK_SKEW_SECS as u64 {
            return Err("stale request timestamp".to_string());
        }

        // M-23: Verify Host / x-arblarg-target-domain matches self.domain and bind
        // target domain into the canonical signed payload to prevent cross-node replay.
        let expected_target = normalize_target_domain(&self.domain);
        let host_target = req
            .header("host")
            .map(normalize_target_domain)
            .filter(|s| !s.is_empty());
        let header_target = req
            .header("x-arblarg-target-domain")
            .map(normalize_target_domain)
            .filter(|s| !s.is_empty());

        if let Some(ref h) = host_target
            && h != &expected_target
        {
            return Err("host header does not match local arblarg domain".to_string());
        }
        if let Some(ref t) = header_target
            && t != &expected_target
        {
            return Err(
                "x-arblarg-target-domain does not match local arblarg domain".to_string(),
            );
        }
        if host_target.is_none() && header_target.is_none() {
            return Err("missing host or x-arblarg-target-domain".to_string());
        }

        let raw_sha256 = Sha256::digest(&req.body);
        let expected_b64url = BASE64URL_NOPAD.encode(&raw_sha256);
        let expected_legacy_hex = format!("sha-256={}", HEXLOWER.encode(&raw_sha256));
        let digest_trimmed = digest_hdr.trim();
        let digest_ok = (digest_trimmed.len() == expected_b64url.len()
            && bool::from(digest_trimmed.as_bytes().ct_eq(expected_b64url.as_bytes())))
            || (digest_trimmed.len() == expected_legacy_hex.len()
                && bool::from(digest_trimmed.as_bytes().ct_eq(expected_legacy_hex.as_bytes())));
        if !digest_ok {
            return Err("content digest mismatch".to_string());
        }

        let replay_key = format!("{domain}:{request_id}");
        {
            let now_u = unix_now();
            let replays = self.replay_cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(&seen_ts) = replays.get(&replay_key)
                && now_u.saturating_sub(seen_ts) <= MAX_CLOCK_SKEW_SECS as u64
            {
                return Err("replayed request id".to_string());
            }
        }

        {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            if st.invite_only {
                let explicitly_peered = st
                    .peers
                    .get(&domain)
                    .is_some_and(|rec| rec.state != PeerTrustState::QuarantinedReplaced);
                if !explicitly_peered {
                    return Err("invite_only: unknown peer domain rejected".to_string());
                }
            }
        }

        let (vk, discovered_keys) = self.resolve_peer_key(&domain, key_id).await?;
        let sig_bytes = BASE64URL_NOPAD
            .decode(sig_b64.as_bytes())
            .map_err(|_| "invalid signature base64url".to_string())?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| "invalid signature".to_string())?;

        let canonical = canonical_request_string_with_target(
            &domain,
            &req.method,
            &req.path,
            &req.query,
            ts_raw,
            digest_trimmed,
            request_id,
            &expected_target,
        );
        vk.verify_strict(canonical.as_bytes(), &sig)
            .map_err(|_| "request signature verification failed".to_string())?;

        // Persist newly discovered peer and record replay ID ONLY AFTER signature verifies.
        if let Some(keys) = discovered_keys {
            let (invite_only, already_peered, peer_count) = {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                (st.invite_only, st.peers.contains_key(&domain), st.peers.len())
            };
            if invite_only && !already_peered {
                return Err("invite_only: automatic TOFU peering disabled".to_string());
            }
            if already_peered || peer_count < 4096 {
                self.apply_peer_discovery_keys(&domain, keys)?;
            }
        }
        {
            let now_u = unix_now();
            let mut replays = self.replay_cache.write().unwrap_or_else(|e| e.into_inner());
            replays.retain(|_, ts| now_u.saturating_sub(*ts) <= MAX_CLOCK_SKEW_SECS as u64);
            if replays.contains_key(&replay_key) {
                return Err("replayed request id".to_string());
            }
            if replays.len() >= MAX_REPLAY_IDS {
                return Err("replay cache saturated".to_string());
            }
            replays.insert(replay_key, now_u);
        }

        Ok(domain)
    }

    fn find_duplicate_event(&self, origin_domain: &str, dedup_key: &str) -> bool {
        let key = dedup_key.trim();
        if key.is_empty() {
            return false;
        }
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.events.iter().any(|e| {
            e.origin_domain.eq_ignore_ascii_case(origin_domain)
                && (e.idempotency_key == key || e.event_id == key)
        })
    }

    pub fn append_event(
        &self,
        stream_id: String,
        origin_domain: String,
        actor: String,
        event_type: String,
        body: String,
    ) -> ArblargEventEnvelope {
        self.append_event_inner(stream_id, origin_domain, actor, event_type, body, None)
    }

    fn append_event_inner(
        &self,
        stream_id: String,
        origin_domain: String,
        actor: String,
        event_type: String,
        mut body: String,
        external_idempotency_key: Option<String>,
    ) -> ArblargEventEnvelope {
        if body.len() > MAX_EVENT_BODY_BYTES {
            let mut end = MAX_EVENT_BODY_BYTES;
            while end > 0 && !body.is_char_boundary(end) {
                end -= 1;
            }
            body.truncate(end);
        }
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        let sequence = st.next_seq;
        st.next_seq = st.next_seq.saturating_add(1);
        let now = unix_now();
        let event_id = format!("ev-{}", uuid::Uuid::new_v4());
        let idempotency_key = external_idempotency_key
            .map(|k| k.trim().chars().take(128).collect::<String>())
            .filter(|k| !k.is_empty())
            .unwrap_or_else(|| event_id.clone());
        let sent_at = format_rfc3339(now);
        let payload = serde_json::json!({
            "room_id": stream_id,
            "actor": actor,
            "body": body
        });
        let sig_val = self
            .signing_key()
            .ok()
            .map(|sk| {
                let sign_input = canonical_event_signature_payload(
                    "arblarg",
                    "1.0",
                    &event_type,
                    &event_id,
                    &origin_domain,
                    &stream_id,
                    sequence,
                    &sent_at,
                    &idempotency_key,
                    &payload,
                );
                BASE64URL_NOPAD.encode(&sk.sign(sign_input.as_bytes()).to_bytes())
            })
            .unwrap_or_default();

        let ev = ArblargEventEnvelope {
            protocol: "arblarg".to_string(),
            protocol_id: "arblarg".to_string(),
            protocol_version: "1.0".to_string(),
            event_type,
            event_id,
            origin_domain,
            stream_id,
            sequence,
            sent_at,
            idempotency_key,
            payload,
            signature: ArblargSignature {
                algorithm: "ed25519".to_string(),
                key_id: self.identity.key_id.clone(),
                value: sig_val,
            },
            created_ts: now,
        };
        st.events.push(ev.clone());
        let cutoff = now.saturating_sub(st.retention_hours.clamp(1, 8760) * 3600);
        if self.retention == RetentionMode::RamOnly {
            let mut ring: VecDeque<ArblargEventEnvelope> = st
                .events
                .drain(..)
                .filter(|e| e.created_ts == 0 || e.created_ts >= cutoff)
                .collect();
            while ring.len() > self.max_ring_events {
                ring.pop_front();
            }
            st.events = ring.into_iter().collect();
        } else if st.events.len() > self.max_ring_events {
            let drop_count = st.events.len() - self.max_ring_events;
            st.events.drain(0..drop_count);
        }
        let _ = self.store.save_json("state.json", &*st, false);

        if let Ok(frame) = serde_json::to_string(&serde_json::json!({"op": "event", "event": &ev})) {
            let _ = self.live_tx.send(frame);
        }
        ev
    }

    pub async fn handle_ws(self: Arc<Self>, req: HttpRequest, mut stream: TcpStream) {
        let Some(ws_key) = req.header("sec-websocket-key").map(str::to_string) else {
            return;
        };
        let proto = req
            .header("sec-websocket-protocol")
            .and_then(|p| p.split(',').map(str::trim).find(|s| *s == "arblarg.session.v1"));

        if send_upgrade_response(&mut stream, &ws_key, proto).await.is_err() {
            return;
        }

        // Send initial hello + recent public-channel history replay.
        let hello = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            let public_channels: Vec<&ArblargChannel> =
                st.channels.iter().filter(|c| !c.private).collect();
            let public_ids: BTreeSet<&str> =
                public_channels.iter().map(|c| c.id.as_str()).collect();
            let mut recent: Vec<&ArblargEventEnvelope> = st
                .events
                .iter()
                .rev()
                .filter(|e| public_ids.contains(e.stream_id.as_str()))
                .take(30)
                .collect();
            recent.reverse();
            serde_json::json!({
                "op": "hello",
                "protocol": "arblarg/1.0",
                "domain": self.domain,
                "channels": public_channels,
                "events": recent
            })
            .to_string()
        };
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = WsReader::new(read_half);
        if timeout(Duration::from_secs(15), write_ws_text_to(&mut write_half, &hello))
            .await
            .is_err()
        {
            return;
        }

        let mut rx = self.live_tx.subscribe();
        let mut ping_interval = tokio::time::interval(Duration::from_secs(30));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_interval.tick().await;
        let mut awaiting_pong = false;
        let write_timeout = Duration::from_secs(15);

        loop {
            tokio::select! {
                msg = reader.read_message() => {
                    match msg {
                        Ok(WsMessage::Ping(p)) => {
                            awaiting_pong = false;
                            if !matches!(timeout(write_timeout, write_ws_pong_to(&mut write_half, &p)).await, Ok(Ok(()))) {
                                break;
                            }
                        }
                        Ok(WsMessage::Pong(_)) => {
                            awaiting_pong = false;
                        }
                        Ok(WsMessage::Binary(_)) => {
                            awaiting_pong = false;
                        }
                        Ok(WsMessage::Close) | Err(_) => break,
                        Ok(WsMessage::Text(txt)) => {
                            awaiting_pong = false;
                            if let Ok(cmd) = serde_json::from_str::<serde_json::Value>(&txt) {
                                if cmd["op"].as_str() == Some("ping") {
                                    let _ = timeout(write_timeout, write_ws_text_to(&mut write_half, "{\"op\":\"pong\"}")).await;
                                } else if cmd["op"].as_str() == Some("send") {
                                    let tok = cmd["token"].as_str().unwrap_or("");
                                    let guest_tok = cmd["guest_token"].as_str().unwrap_or("");
                                    let room = cmd["room_id"].as_str().unwrap_or("general").to_string();
                                    let body = cmd["body"].as_str().unwrap_or("").trim().to_string();
                                    if !self.admin_token.is_empty()
                                        && tok.len() == self.admin_token.len()
                                        && bool::from(tok.as_bytes().ct_eq(self.admin_token.as_bytes()))
                                    {
                                        let actor = cmd["actor"].as_str().map(String::from)
                                            .unwrap_or_else(|| format!("owner@{}", self.domain));
                                        if !body.is_empty() && body.len() <= MAX_EVENT_BODY_BYTES {
                                            let _ = self.append_event(room, self.domain.clone(), actor, "message.create".into(), body);
                                        }
                                    } else if !guest_tok.is_empty()
                                        && let Ok(handle) = self.authenticate_guest_token(guest_tok)
                                        && self.is_public_channel(&room)
                                        && self.check_guest_rate_limit(
                                            &format!("msg:{handle}"),
                                            GUEST_MSG_WINDOW_SECS,
                                            GUEST_MSG_MAX_IN_WINDOW,
                                        )
                                        && !body.is_empty()
                                        && body.len() <= MAX_EVENT_BODY_BYTES
                                    {
                                        let actor = format!("{handle}@{}", self.domain);
                                        let _ = self.append_event(room, self.domain.clone(), actor, "message.create".into(), body);
                                    }
                                }
                            }
                        }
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
                live = rx.recv() => {
                    match live {
                        Ok(frame) => {
                            if !self.frame_allowed_for_public_ws(&frame) {
                                continue;
                            }
                            if !matches!(timeout(write_timeout, write_ws_text_to(&mut write_half, &frame)).await, Ok(Ok(()))) {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
            }
        }
    }

    pub async fn handle(&self, req: HttpRequest) -> HttpResponse {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/health") | ("GET", "/_arblarg/health") => {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "role": "arblarg_node",
                        "domain": self.domain,
                        "retention": self.retention.as_str(),
                        "voice_relay": self.voice_relay,
                        "sev_snp_attested": self.sev_snp_attested,
                        "channels_count": st.channels.len(),
                        "events_count": st.events.len(),
                        "invite_only": st.invite_only,
                        "banned_count": st.banned_users.len(),
                        "uptime_secs": unix_now().saturating_sub(self.started_at)
                    }),
                )
            }
            ("GET", "/.well-known/_arblarg") | ("GET", "/.well-known/_arblarg/1.0") => {
                HttpResponse::json(200, &self.discovery_document())
            }
            ("GET", "/_arblarg/profiles") => HttpResponse::json(
                200,
                &serde_json::json!({
                    "protocol": "arblarg",
                    "protocol_version": "1.0",
                    "compatibility": ["arblarg/1.0"],
                    "supported_event_types": [
                        "message.create", "message.update", "message.delete",
                        "reaction.add", "reaction.remove", "membership.upsert",
                        "urn:arblarg:ext:voice:1#dm.call.invite"
                    ],
                    "transport_profiles": {
                        "preferred_order": ["websocket", "http"],
                        "fallback_order": ["http"]
                    },
                    "features": {
                        "retention_mode": self.retention.as_str(),
                        "voice_relay": self.voice_relay,
                        "sev_snp_attested": self.sev_snp_attested
                    }
                }),
            ),
            ("GET", "/_arblarg/servers") | ("GET", "/_arblarg/servers/public") => {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                let visible_channels: Vec<&ArblargChannel> = st
                    .channels
                    .iter()
                    .filter(|c| !c.private)
                    .collect();
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "domain": self.domain,
                        "servers": [{
                            "server_id": st.server_id,
                            "name": st.server_name,
                            "invite_only": st.invite_only,
                            "channels": visible_channels,
                            "retention_mode": self.retention.as_str(),
                            "theme": st.theme
                        }]
                    }),
                )
            }
            ("GET", "/_arblarg/streams/events") | ("GET", "/_arblarg/sync") => {
                let since = req
                    .query_param("since")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let limit = req
                    .query_param("limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(100)
                    .clamp(1, 500);
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                let public_channels: BTreeSet<&str> = st
                    .channels
                    .iter()
                    .filter(|c| !c.private)
                    .map(|c| c.id.as_str())
                    .collect();
                let items: Vec<&ArblargEventEnvelope> = st
                    .events
                    .iter()
                    .filter(|e| e.sequence > since && public_channels.contains(e.stream_id.as_str()))
                    .take(limit)
                    .collect();
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "protocol": "arblarg",
                        "domain": self.domain,
                        "cursor": items.last().map(|e| e.sequence).unwrap_or(since),
                        "events": items
                    }),
                )
            }
            ("POST", "/_arblarg/events") => match self.verify_federation_request(&req).await {
                Ok(peer_domain) => {
                    let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                        Ok(v) => v,
                        Err(_) => {
                            return HttpResponse::json(
                                400,
                                &serde_json::json!({"ok": false, "error": "invalid_json"}),
                            );
                        }
                    };
                    let raw_room = parsed["stream_id"]
                        .as_str()
                        .or_else(|| parsed["room_id"].as_str())
                        .or_else(|| parsed["payload"]["room_id"].as_str())
                        .or_else(|| parsed["payload"]["refs"]["channel_id"].as_str())
                        .unwrap_or("general");
                    let room_id = normalize_channel_id(raw_room);
                    let actor = extract_federated_actor(&parsed);
                    let event_type = parsed["event_type"]
                        .as_str()
                        .unwrap_or("message.create")
                        .to_string();
                    let body = extract_federated_body(&parsed);
                    let incoming_event_id = parsed["event_id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let dedup_key = incoming_event_id.clone().or_else(|| {
                        parsed["idempotency_key"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    });
                    if body.len() > MAX_EVENT_BODY_BYTES {
                        return HttpResponse::json(
                            413,
                            &serde_json::json!({"ok": false, "error": "event_body_too_large"}),
                        );
                    }
                    if let Err((status, err)) =
                        self.authorize_federated_event(&peer_domain, &room_id, &actor)
                    {
                        return HttpResponse::json(
                            status,
                            &serde_json::json!({"ok": false, "error": err}),
                        );
                    }
                    if let Some(ref key) = dedup_key
                        && self.find_duplicate_event(&peer_domain, key)
                    {
                        return HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "ok": true,
                                "status": "duplicate",
                                "event_id": incoming_event_id.as_deref().unwrap_or(key)
                            }),
                        );
                    }
                    let ev = self.append_event_inner(
                        room_id,
                        peer_domain,
                        actor,
                        event_type,
                        body,
                        dedup_key,
                    );
                    HttpResponse::json(
                        200,
                        &serde_json::json!({"ok": true, "status": "applied", "event": ev}),
                    )
                }
                Err(reason) => {
                    let status = if reason == "replay cache saturated" {
                        429
                    } else {
                        401
                    };
                    HttpResponse::json(status, &serde_json::json!({"ok": false, "error": reason}))
                }
            },
            ("POST", "/_arblarg/events/batch") => match self.verify_federation_request(&req).await {
                Ok(peer_domain) => {
                    let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                        Ok(v) => v,
                        Err(_) => {
                            return HttpResponse::json(
                                400,
                                &serde_json::json!({"ok": false, "error": "invalid_json"}),
                            );
                        }
                    };
                    let mut applied = 0usize;
                    let mut rejected = 0usize;
                    let mut results: Vec<serde_json::Value> = Vec::new();
                    if let Some(arr) = parsed["events"].as_array() {
                        for item in arr.iter().take(100) {
                            if extract_federated_body(item).len() > MAX_EVENT_BODY_BYTES {
                                return HttpResponse::json(
                                    413,
                                    &serde_json::json!({"ok": false, "error": "event_body_too_large"}),
                                );
                            }
                        }
                        for item in arr.iter().take(100) {
                            let incoming_event_id = item["event_id"]
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                            let dedup_key = incoming_event_id.clone().or_else(|| {
                                item["idempotency_key"]
                                    .as_str()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string)
                            });
                            let raw_room = item["stream_id"]
                                .as_str()
                                .or_else(|| item["room_id"].as_str())
                                .or_else(|| item["payload"]["room_id"].as_str())
                                .or_else(|| item["payload"]["refs"]["channel_id"].as_str())
                                .unwrap_or("general");
                            let room_id = normalize_channel_id(raw_room);
                            let actor = extract_federated_actor(item);
                            let event_type = item["event_type"]
                                .as_str()
                                .unwrap_or("message.create")
                                .to_string();
                            let body = extract_federated_body(item);
                            if let Err((_status, err)) =
                                self.authorize_federated_event(&peer_domain, &room_id, &actor)
                            {
                                rejected += 1;
                                results.push(serde_json::json!({
                                    "event_id": incoming_event_id,
                                    "status": "rejected",
                                    "reason": err,
                                    "code": err
                                }));
                                continue;
                            }
                            if let Some(ref key) = dedup_key
                                && self.find_duplicate_event(&peer_domain, key)
                            {
                                results.push(serde_json::json!({
                                    "event_id": incoming_event_id.as_deref().unwrap_or(key),
                                    "status": "duplicate"
                                }));
                                continue;
                            }
                            let ev = self.append_event_inner(
                                room_id,
                                peer_domain.clone(),
                                actor,
                                event_type,
                                body,
                                dedup_key,
                            );
                            applied += 1;
                            let result_event_id = incoming_event_id.unwrap_or(ev.event_id);
                            results.push(serde_json::json!({
                                "event_id": result_event_id,
                                "status": "applied"
                            }));
                        }
                    }
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "applied": applied,
                            "rejected": rejected,
                            "results": results
                        }),
                    )
                }
                Err(reason) => {
                    let status = if reason == "replay cache saturated" {
                        429
                    } else {
                        401
                    };
                    HttpResponse::json(status, &serde_json::json!({"ok": false, "error": reason}))
                }
            },
            ("POST", "/_arblarg/ephemeral") => match self.verify_federation_request(&req).await {
                Ok(_) => HttpResponse::json(202, &serde_json::json!({"ok": true})),
                Err(reason) => {
                    let status = if reason == "replay cache saturated" {
                        429
                    } else {
                        401
                    };
                    HttpResponse::json(status, &serde_json::json!({"ok": false, "error": reason}))
                }
            },
            ("GET", "/theme.css") | ("GET", "/_arblarg/theme.css") | ("GET", "/chat/theme.css") => {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                HttpResponse::css(200, st.theme.render_css())
            }
            ("POST", "/api/admin/theme") | ("POST", "/_arblarg/api/admin/theme") => {
                if !crate::http::verify_signed_admin_request_now(&self.admin_token, &req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                match ThemeConfig::from_json_slice(&req.body) {
                    Ok(clean) => {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.theme = clean.clone();
                        if !clean.title.trim().is_empty() {
                            st.server_name = clean.title.trim().to_string();
                        }
                        let _ = self.store.save_json("state.json", &*st, false);
                        HttpResponse::json(200, &serde_json::json!({"ok": true, "theme": clean}))
                    }
                    Err(_) => HttpResponse::json(
                        400,
                        &serde_json::json!({"ok": false, "error": "invalid_theme"}),
                    ),
                }
            }
            ("POST", "/api/admin/config") | ("POST", "/_arblarg/api/admin/config") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                if let Some(hours) = parsed.get("retention_hours").and_then(|v| v.as_u64()) {
                    st.retention_hours = hours.clamp(1, 8760);
                    if self.retention == RetentionMode::RamOnly {
                        let cutoff = unix_now().saturating_sub(st.retention_hours * 3600);
                        st.events.retain(|e| e.created_ts == 0 || e.created_ts >= cutoff);
                    }
                }
                if let Some(list) = parsed.get("blocked_domains").and_then(|v| v.as_array()) {
                    st.blocked_domains = list
                        .iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                        .filter(|s| is_valid_rfc1035_hostname(s))
                        .take(256)
                        .collect();
                }
                let _ = self.store.save_json("state.json", &*st, false);
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "retention_hours": st.retention_hours,
                        "blocked_domains": st.blocked_domains
                    }),
                )
            }
            ("POST", "/api/admin/peers") | ("POST", "/_arblarg/api/admin/peers") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let Some(peer) = parsed["domain"].as_str().map(|s| s.trim().to_ascii_lowercase())
                else {
                    return HttpResponse::json(400, &serde_json::json!({"ok": false}));
                };
                if !is_valid_rfc1035_hostname(&peer) {
                    return HttpResponse::json(
                        400,
                        &serde_json::json!({"ok": false, "error": "invalid_domain"}),
                    );
                }
                let Some(pubkey) = parsed["public_key"].as_str() else {
                    return HttpResponse::json(400, &serde_json::json!({"ok": false}));
                };
                let key_id = parsed["key_id"].as_str().unwrap_or("default").to_string();
                let mut keys = BTreeMap::new();
                keys.insert(key_id, pubkey.to_string());
                match self.apply_peer_discovery_keys(&peer, keys) {
                    Ok(state) => HttpResponse::json(200, &serde_json::json!({"ok": true, "state": state})),
                    Err(e) => HttpResponse::json(409, &serde_json::json!({"ok": false, "error": e})),
                }
            }
            ("POST", "/api/admin/messages") | ("POST", "/_arblarg/api/admin/messages") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let room_id = parsed["room_id"].as_str().unwrap_or("general").to_string();
                let actor = parsed["actor"]
                    .as_str()
                    .map(String::from)
                    .unwrap_or_else(|| format!("owner@{}", self.domain));
                let body = parsed["body"].as_str().unwrap_or("").to_string();
                if body.len() > MAX_EVENT_BODY_BYTES {
                    return HttpResponse::json(
                        413,
                        &serde_json::json!({"ok": false, "error": "event_body_too_large"}),
                    );
                }
                let ev = self.append_event(
                    room_id,
                    self.domain.clone(),
                    actor,
                    "message.create".to_string(),
                    body,
                );
                HttpResponse::json(201, &serde_json::json!({"ok": true, "event": ev}))
            }
            ("POST", "/api/admin/export") | ("POST", "/_arblarg/api/admin/export") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let passphrase = parsed["passphrase"].as_str().unwrap_or("");
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                let raw = serde_json::to_vec(&*st).unwrap_or_default();
                match encrypt_export_snapshot(&raw, passphrase) {
                    Ok(snap) => HttpResponse::json(200, &snap),
                    Err(e) => {
                        HttpResponse::json(422, &serde_json::json!({"ok": false, "error": e}))
                    }
                }
            }
            ("GET", "/api/admin/export") | ("GET", "/_arblarg/api/admin/export") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "domain": self.domain,
                        "server_id": st.server_id,
                        "server_name": st.server_name,
                        "invite_only": st.invite_only,
                        "channels": st.channels,
                        "events": st.events,
                        "moderators": st.moderators,
                        "banned_users": st.banned_users,
                        "theme": st.theme
                    }),
                )
            }
            ("GET", "/api/admin/state") | ("GET", "/_arblarg/api/admin/state") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "domain": self.domain,
                        "server_id": st.server_id,
                        "server_name": st.server_name,
                        "invite_only": st.invite_only,
                        "invite_code": st.invite_code,
                        "channels": st.channels,
                        "moderators": st.moderators,
                        "banned_users": st.banned_users,
                        "events_count": st.events.len(),
                        "retention_hours": st.retention_hours,
                        "blocked_domains": st.blocked_domains,
                        "theme": st.theme
                    }),
                )
            }
            ("POST", "/api/admin/channels") | ("POST", "/_arblarg/api/admin/channels") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let raw_name = parsed["name"]
                    .as_str()
                    .or_else(|| parsed["slug"].as_str())
                    .unwrap_or("");
                let slug = sanitize_channel_slug(raw_name);
                if slug.is_empty() {
                    return HttpResponse::json(
                        422,
                        &serde_json::json!({"ok": false, "error": "invalid_channel_name"}),
                    );
                }
                let topic = parsed["topic"]
                    .as_str()
                    .or_else(|| parsed["description"].as_str())
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(200)
                    .collect::<String>();
                let private = parsed["private"].as_bool().unwrap_or(false);
                let allowed_actors: BTreeSet<String> = parsed["allowed_actors"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .map(Self::normalize_actor_id)
                            .filter(|s| !s.is_empty())
                            .take(256)
                            .collect()
                    })
                    .unwrap_or_default();
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                if st.channels.len() >= 64 {
                    return HttpResponse::json(
                        422,
                        &serde_json::json!({"ok": false, "error": "channel_limit_reached"}),
                    );
                }
                if st.channels.iter().any(|c| c.id == slug) {
                    return HttpResponse::json(
                        409,
                        &serde_json::json!({"ok": false, "error": "channel_exists"}),
                    );
                }
                let ch = ArblargChannel {
                    id: slug.clone(),
                    name: slug,
                    topic,
                    private,
                    allowed_actors,
                };
                st.channels.push(ch.clone());
                let _ = self.store.save_json("state.json", &*st, false);
                HttpResponse::json(
                    201,
                    &serde_json::json!({"ok": true, "channel": ch, "channels": st.channels}),
                )
            }
            ("PATCH", path)
                if path.starts_with("/api/admin/channels/")
                    || path.starts_with("/_arblarg/api/admin/channels/") =>
            {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let slug = path
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                let Some(ch) = st.channels.iter_mut().find(|c| c.id == slug) else {
                    return HttpResponse::json(
                        404,
                        &serde_json::json!({"ok": false, "error": "channel_not_found"}),
                    );
                };
                if let Some(new_name) = parsed["name"].as_str() {
                    let clean = sanitize_channel_slug(new_name);
                    if !clean.is_empty() && slug != "general" {
                        ch.name = clean;
                    }
                }
                if let Some(topic) = parsed["topic"].as_str().or_else(|| parsed["description"].as_str()) {
                    ch.topic = topic.trim().chars().take(200).collect();
                }
                if let Some(private) = parsed["private"].as_bool() {
                    ch.private = private && slug != "general";
                }
                if let Some(arr) = parsed["allowed_actors"].as_array() {
                    ch.allowed_actors = arr
                        .iter()
                        .filter_map(|v| v.as_str())
                        .map(Self::normalize_actor_id)
                        .filter(|s| !s.is_empty())
                        .take(256)
                        .collect();
                }
                if let Some(actor) = parsed["add_actor"].as_str() {
                    let norm = Self::normalize_actor_id(actor);
                    if !norm.is_empty() && ch.allowed_actors.len() < 256 {
                        ch.allowed_actors.insert(norm);
                    }
                }
                if let Some(actor) = parsed["remove_actor"].as_str() {
                    let norm = Self::normalize_actor_id(actor);
                    ch.allowed_actors.remove(&norm);
                }
                let updated = ch.clone();
                let _ = self.store.save_json("state.json", &*st, false);
                HttpResponse::json(
                    200,
                    &serde_json::json!({"ok": true, "channel": updated, "channels": st.channels}),
                )
            }
            ("DELETE", path)
                if path.starts_with("/api/admin/channels/")
                    || path.starts_with("/_arblarg/api/admin/channels/") =>
            {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let slug = path
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if slug == "general" {
                    return HttpResponse::json(
                        422,
                        &serde_json::json!({"ok": false, "error": "cannot_delete_general"}),
                    );
                }
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                let before = st.channels.len();
                st.channels.retain(|c| c.id != slug);
                if st.channels.len() == before {
                    return HttpResponse::json(
                        404,
                        &serde_json::json!({"ok": false, "error": "channel_not_found"}),
                    );
                }
                let _ = self.store.save_json("state.json", &*st, false);
                HttpResponse::json(200, &serde_json::json!({"ok": true, "channels": st.channels}))
            }
            ("POST", "/api/admin/moderation") | ("POST", "/_arblarg/api/admin/moderation") => {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let action = parsed["action"].as_str().unwrap_or("");
                let handle = parsed["handle"]
                    .as_str()
                    .unwrap_or("")
                    .trim()
                    .trim_start_matches('@')
                    .to_ascii_lowercase();
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                match action {
                    "ban" if !handle.is_empty() => {
                        st.banned_users.insert(handle);
                    }
                    "unban" if !handle.is_empty() => {
                        st.banned_users.remove(&handle);
                    }
                    "mod" if !handle.is_empty() => {
                        st.moderators.insert(handle);
                    }
                    "unmod" if !handle.is_empty() => {
                        st.moderators.remove(&handle);
                    }
                    "set_invite_only" => {
                        st.invite_only = parsed["invite_only"].as_bool().unwrap_or(false);
                        if parsed["rotate_invite"].as_bool().unwrap_or(false) {
                            st.invite_code = uuid::Uuid::new_v4().to_string()[..12].to_string();
                        }
                    }
                    _ => {
                        return HttpResponse::json(
                            422,
                            &serde_json::json!({"ok": false, "error": "invalid_moderation_action"}),
                        );
                    }
                }
                let _ = self.store.save_json("state.json", &*st, false);
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "invite_only": st.invite_only,
                        "invite_code": st.invite_code,
                        "banned_users": st.banned_users,
                        "moderators": st.moderators
                    }),
                )
            }
            ("PATCH", path)
                if path.starts_with("/api/admin/messages/")
                    || path.starts_with("/_arblarg/api/admin/messages/") =>
            {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let event_id = path.rsplit('/').next().unwrap_or("");
                let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::json(400, &serde_json::json!({"ok": false})),
                };
                let body = parsed["body"].as_str().unwrap_or("").trim().to_string();
                if body.is_empty() || body.len() > MAX_EVENT_BODY_BYTES {
                    return HttpResponse::json(422, &serde_json::json!({"ok": false}));
                }
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                let Some(ev) = st.events.iter_mut().find(|e| e.event_id == event_id) else {
                    return HttpResponse::json(404, &serde_json::json!({"ok": false}));
                };
                ev.payload["body"] = serde_json::Value::String(body.clone());
                ev.payload["edited_at"] = serde_json::Value::String(format_rfc3339(unix_now()));
                if let Ok(sk) = self.signing_key() {
                    let sign_input = canonical_event_signature_payload(
                        &ev.protocol_id,
                        &ev.protocol_version,
                        &ev.event_type,
                        &ev.event_id,
                        &ev.origin_domain,
                        &ev.stream_id,
                        ev.sequence,
                        &ev.sent_at,
                        &ev.idempotency_key,
                        &ev.payload,
                    );
                    ev.signature.key_id = self.identity.key_id.clone();
                    ev.signature.value =
                        BASE64URL_NOPAD.encode(&sk.sign(sign_input.as_bytes()).to_bytes());
                }
                let updated = ev.clone();
                let _ = self.store.save_json("state.json", &*st, false);
                let _ = self.live_tx.send(
                    serde_json::json!({"op": "event", "event": &updated}).to_string(),
                );
                HttpResponse::json(200, &serde_json::json!({"ok": true, "event": updated}))
            }
            ("DELETE", path)
                if path.starts_with("/api/admin/messages/")
                    || path.starts_with("/_arblarg/api/admin/messages/") =>
            {
                if !self.is_admin_authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false}));
                }
                let event_id = path.rsplit('/').next().unwrap_or("");
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                let before = st.events.len();
                st.events.retain(|e| e.event_id != event_id);
                if st.events.len() == before {
                    return HttpResponse::json(404, &serde_json::json!({"ok": false}));
                }
                let _ = self.store.save_json("state.json", &*st, false);
                let _ = self.live_tx.send(
                    serde_json::json!({"op": "delete", "event_id": event_id}).to_string(),
                );
                HttpResponse::json(200, &serde_json::json!({"ok": true, "deleted": event_id}))
            }
            ("GET", path)
                if path.starts_with("/_arblarg/servers/") && path.ends_with("/snapshot") =>
            {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                let visible_channels: Vec<&ArblargChannel> = st
                    .channels
                    .iter()
                    .filter(|c| !c.private)
                    .collect();
                let public_ids: BTreeSet<&str> = visible_channels
                    .iter()
                    .map(|c| c.id.as_str())
                    .collect();
                let visible_events: Vec<&ArblargEventEnvelope> = st
                    .events
                    .iter()
                    .filter(|e| public_ids.contains(e.stream_id.as_str()))
                    .collect();
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "protocol": "arblarg",
                        "domain": self.domain,
                        "server_id": st.server_id,
                        "channels": visible_channels,
                        "events": visible_events,
                        "cursor": st.next_seq.saturating_sub(1)
                    }),
                )
            }
            ("GET", "/_arblarg/chat.css") | ("GET", "/chat/chat.css") => {
                HttpResponse::css(200, ARBLARG_CHAT_CSS.to_string())
            }
            ("GET", "/_arblarg/chat.js") | ("GET", "/chat/chat.js") => HttpResponse::text(
                200,
                "application/javascript; charset=utf-8",
                ARBLARG_CHAT_JS.as_bytes(),
            )
            .with_header("Cache-Control", "public, max-age=60"),
            ("GET", "/_arblarg/guest/info") | ("GET", "/chat/api/info") => {
                self.handle_guest_info()
            }
            ("POST", "/_arblarg/guest/register") | ("POST", "/chat/api/register") => {
                self.handle_guest_register(&req)
            }
            ("POST", "/_arblarg/guest/messages") | ("POST", "/chat/api/messages") => {
                self.handle_guest_message(&req)
            }
            ("GET", path) if path.starts_with("/invite/") => {
                let code = path.trim_start_matches("/invite/").trim();
                let target = if code.is_empty() {
                    format!("https://elektrine.com/chat?join={}", self.domain)
                } else {
                    format!(
                        "https://elektrine.com/chat?join={}&invite={}",
                        self.domain, code
                    )
                };
                HttpResponse::redirect(302, target)
            }
            ("GET", "/") | ("GET", "/chat") | ("GET", "/chat/") => {
                HttpResponse::redirect(302, format!("https://elektrine.com/chat?join={}", self.domain))
            }
            _ => HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"})),
        }
    }

    fn handle_guest_info(&self) -> HttpResponse {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        let public_channels: Vec<&ArblargChannel> =
            st.channels.iter().filter(|c| !c.private).collect();
        let public_ids: BTreeSet<&str> = public_channels.iter().map(|c| c.id.as_str()).collect();
        let mut recent_events: Vec<&ArblargEventEnvelope> = st
            .events
            .iter()
            .rev()
            .filter(|e| public_ids.contains(e.stream_id.as_str()))
            .take(50)
            .collect();
        recent_events.reverse();

        HttpResponse::json(
            200,
            &serde_json::json!({
                "ok": true,
                "domain": self.domain,
                "server_id": st.server_id,
                "server_name": st.server_name,
                "title": st.theme.title,
                "tagline": st.theme.tagline,
                "invite_only": st.invite_only,
                "sev_snp_attested": self.sev_snp_attested,
                "member_count": st.local_members.len(),
                "channels": public_channels,
                "events": recent_events,
            }),
        )
    }

    fn handle_guest_register(&self, req: &HttpRequest) -> HttpResponse {
        if !self.check_guest_rate_limit(
            "register:global",
            GUEST_REG_WINDOW_SECS,
            GUEST_REG_MAX_IN_WINDOW,
        ) {
            return HttpResponse::json(
                429,
                &serde_json::json!({"ok": false, "error": "rate_limited"}),
            );
        }

        let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                return HttpResponse::json(
                    400,
                    &serde_json::json!({"ok": false, "error": "invalid_json"}),
                );
            }
        };

        let Some(handle) = parsed["handle"].as_str().and_then(sanitize_guest_handle) else {
            return HttpResponse::json(
                400,
                &serde_json::json!({"ok": false, "error": "invalid_handle"}),
            );
        };

        let public_key_b64 = match parsed["public_key_b64"].as_str() {
            Some(pk) if !pk.trim().is_empty() => {
                if decode_ed25519_pubkey(pk.trim()).is_err() {
                    return HttpResponse::json(
                        400,
                        &serde_json::json!({"ok": false, "error": "invalid_public_key"}),
                    );
                }
                Some(pk.trim().to_string())
            }
            _ => None,
        };

        let supplied_invite = parsed["invite_code"].as_str().unwrap_or("").trim();
        let actor = format!("{handle}@{}", self.domain);

        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        if st.banned_users.contains(&handle) || st.banned_users.contains(&actor) {
            return HttpResponse::json(403, &serde_json::json!({"ok": false, "error": "banned"}));
        }

        if st.invite_only {
            let expected = st.invite_code.as_bytes();
            let provided = supplied_invite.as_bytes();
            if expected.is_empty()
                || provided.len() != expected.len()
                || !bool::from(provided.ct_eq(expected))
            {
                return HttpResponse::json(
                    403,
                    &serde_json::json!({"ok": false, "error": "invite_required"}),
                );
            }
        }

        if st.local_members.contains_key(&handle) {
            return HttpResponse::json(
                409,
                &serde_json::json!({"ok": false, "error": "handle_taken"}),
            );
        }

        if st.local_members.len() >= MAX_LOCAL_MEMBERS {
            return HttpResponse::json(
                503,
                &serde_json::json!({"ok": false, "error": "member_limit_reached"}),
            );
        }

        let mut raw_token = [0u8; 32];
        if getrandom::fill(&mut raw_token).is_err() {
            return HttpResponse::json(
                500,
                &serde_json::json!({"ok": false, "error": "rng_failed"}),
            );
        }
        let token = BASE64URL_NOPAD.encode(&raw_token);
        let token_hash = token_sha256_hex(&token);

        st.local_members.insert(
            handle.clone(),
            ArblargLocalMember {
                handle: handle.clone(),
                token_hash,
                public_key_b64,
                created_at: unix_now(),
            },
        );
        let _ = self.store.save_json("state.json", &*st, false);

        HttpResponse::json(
            201,
            &serde_json::json!({
                "ok": true,
                "handle": handle,
                "actor": actor,
                "token": token,
            }),
        )
    }

    fn handle_guest_message(&self, req: &HttpRequest) -> HttpResponse {
        let Some(token) = req.bearer_token() else {
            return HttpResponse::json(
                401,
                &serde_json::json!({"ok": false, "error": "unauthorized"}),
            );
        };

        let handle = match self.authenticate_guest_token(token) {
            Ok(h) => h,
            Err("banned") => {
                return HttpResponse::json(
                    403,
                    &serde_json::json!({"ok": false, "error": "banned"}),
                );
            }
            Err(_) => {
                return HttpResponse::json(
                    401,
                    &serde_json::json!({"ok": false, "error": "unauthorized"}),
                );
            }
        };

        if !self.check_guest_rate_limit(
            &format!("msg:{handle}"),
            GUEST_MSG_WINDOW_SECS,
            GUEST_MSG_MAX_IN_WINDOW,
        ) {
            return HttpResponse::json(
                429,
                &serde_json::json!({"ok": false, "error": "rate_limited"}),
            );
        }

        let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                return HttpResponse::json(
                    400,
                    &serde_json::json!({"ok": false, "error": "invalid_json"}),
                );
            }
        };

        let room_id = parsed["room_id"]
            .as_str()
            .or_else(|| parsed["channel_id"].as_str())
            .map(sanitize_channel_slug)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "general".to_string());
        let body = parsed["body"].as_str().unwrap_or("").trim().to_string();

        if body.is_empty() {
            return HttpResponse::json(
                400,
                &serde_json::json!({"ok": false, "error": "empty_body"}),
            );
        }
        if body.len() > MAX_EVENT_BODY_BYTES {
            return HttpResponse::json(
                413,
                &serde_json::json!({"ok": false, "error": "event_body_too_large"}),
            );
        }

        {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            match st.channels.iter().find(|c| c.id == room_id) {
                None => {
                    return HttpResponse::json(
                        404,
                        &serde_json::json!({"ok": false, "error": "channel_not_found"}),
                    );
                }
                Some(ch) if ch.private => {
                    return HttpResponse::json(
                        403,
                        &serde_json::json!({"ok": false, "error": "private_channel"}),
                    );
                }
                Some(_) => {}
            }
        }

        let actor = format!("{handle}@{}", self.domain);
        let ev = self.append_event(
            room_id,
            self.domain.clone(),
            actor,
            "message.create".to_string(),
            body,
        );
        HttpResponse::json(201, &serde_json::json!({"ok": true, "event": ev}))
    }

    fn authenticate_guest_token(&self, token: &str) -> Result<String, &'static str> {
        let provided_hash = token_sha256_hex(token);
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        let matched = st.local_members.values().find(|m| {
            m.token_hash.len() == provided_hash.len()
                && bool::from(m.token_hash.as_bytes().ct_eq(provided_hash.as_bytes()))
        });
        match matched {
            None => Err("unauthorized"),
            Some(member) => {
                let actor = format!("{}@{}", member.handle, self.domain);
                if st.banned_users.contains(&member.handle) || st.banned_users.contains(&actor) {
                    Err("banned")
                } else {
                    Ok(member.handle.clone())
                }
            }
        }
    }

    fn is_public_channel(&self, channel_id: &str) -> bool {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.channels
            .iter()
            .any(|c| c.id == channel_id && !c.private)
    }

    fn frame_allowed_for_public_ws(&self, frame: &str) -> bool {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(frame) else {
            return false;
        };
        if val["op"].as_str() == Some("event")
            && let Some(room) = val["event"]["stream_id"].as_str()
        {
            return self.is_public_channel(room);
        }
        true
    }

    fn check_guest_rate_limit(&self, bucket: &str, window_secs: u64, max_hits: usize) -> bool {
        let now = unix_now();
        let mut limits = self.guest_rate_limits.write().unwrap_or_else(|e| e.into_inner());
        if limits.len() > 2048 {
            limits.retain(|_, q| {
                q.back()
                    .map(|&ts| now.saturating_sub(ts) <= window_secs)
                    .unwrap_or(false)
            });
        }
        let q = limits.entry(bucket.to_string()).or_default();
        while let Some(&front) = q.front() {
            if now.saturating_sub(front) >= window_secs {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= max_hits {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Builds a normative RFC 5389 STUN Binding Success Response (`0x0101`) with
/// `XOR-MAPPED-ADDRESS` (`0x0020`) for a valid STUN Binding Request (`0x0001`).
pub fn build_stun_binding_response(req: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
    if req.len() < 20 || req[0] != 0x00 || req[1] != 0x01 || req[4..8] != STUN_MAGIC_COOKIE {
        return None;
    }
    let tx_id = &req[8..20];
    let mut attr = Vec::with_capacity(20);
    let xport = peer.port() ^ 0x2112;
    match peer.ip() {
        IpAddr::V4(v4) => {
            attr.extend_from_slice(&[0x00, 0x20, 0x00, 0x08]); // XOR-MAPPED-ADDRESS, len 8
            attr.push(0x00);
            attr.push(0x01); // IPv4
            attr.extend_from_slice(&xport.to_be_bytes());
            let octs = v4.octets();
            for i in 0..4 {
                attr.push(octs[i] ^ STUN_MAGIC_COOKIE[i]);
            }
        }
        IpAddr::V6(v6) => {
            attr.extend_from_slice(&[0x00, 0x20, 0x00, 0x14]); // XOR-MAPPED-ADDRESS, len 20
            attr.push(0x00);
            attr.push(0x02); // IPv6
            attr.extend_from_slice(&xport.to_be_bytes());
            let octs = v6.octets();
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE);
            mask[4..16].copy_from_slice(tx_id);
            for i in 0..16 {
                attr.push(octs[i] ^ mask[i]);
            }
        }
    }

    let mut resp = Vec::with_capacity(20 + attr.len());
    resp.extend_from_slice(&[0x01, 0x01]); // Binding Success Response
    resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    resp.extend_from_slice(&STUN_MAGIC_COOKIE);
    resp.extend_from_slice(tx_id);
    resp.extend_from_slice(&attr);
    Some(resp)
}

fn bind_dual_stack_udp(port: u16) -> Result<std::net::UdpSocket, std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::io::FromRawFd;
        // Create an IPv6 UDP socket with IPV6_V6ONLY=0 so a single listener handles
        // both IPv6 and IPv4-mapped STUN clients on dual-stack nodes.
        let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
        if fd >= 0 {
            let v6only: libc::c_int = 0;
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    &v6only as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_port = port.to_be();
            addr.sin6_addr = libc::in6_addr { s6_addr: [0u8; 16] };
            let rc = unsafe {
                libc::bind(
                    fd,
                    &addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
                sock.set_nonblocking(true)?;
                return Ok(sock);
            }
            unsafe {
                libc::close(fd);
            }
        }
    }
    let sock = std::net::UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], port)))?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

async fn run_stun_listener(port: u16) {
    let Ok(std_sock) = bind_dual_stack_udp(port) else {
        return;
    };
    let Ok(sock) = UdpSocket::from_std(std_sock) else {
        return;
    };
    let mut buf = [0u8; 1500];
    loop {
        if let Ok((n, peer)) = sock.recv_from(&mut buf).await
            && let Some(resp) = build_stun_binding_response(&buf[..n], peer)
        {
            let _ = sock.send_to(&resp, peer).await;
        }
    }
}

/// Normalizes an Arblarg channel/stream identifier into a local channel slug.
/// Handles bare slugs ("general"), "channel:<slug>", and full federated stream URIs
/// ("channel:https://<domain>/_arblarg/channels/<slug>" or "https://<domain>/_arblarg/channels/<slug>").
pub fn normalize_channel_id(raw: &str) -> String {
    let mut s = raw.trim();
    if s.len() >= 8 && s[..8].eq_ignore_ascii_case("channel:") {
        s = s[8..].trim();
    }
    if s.is_empty() {
        return String::new();
    }
    let segment = if let Some((_, after_scheme)) = s.split_once("://") {
        let no_frag = after_scheme.split('#').next().unwrap_or(after_scheme);
        let no_query = no_frag.split('?').next().unwrap_or(no_frag);
        match no_query.split_once('/') {
            Some((_, path)) => path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(""),
            None => "",
        }
    } else if s.contains('/') {
        let no_frag = s.split('#').next().unwrap_or(s);
        let no_query = no_frag.split('?').next().unwrap_or(no_frag);
        no_query
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("")
    } else {
        s
    };
    percent_decode_str(segment).trim().to_ascii_lowercase()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_federated_body(event: &serde_json::Value) -> String {
    event["payload"]["body"]
        .as_str()
        .or_else(|| event["payload"]["message"]["content"].as_str())
        .or_else(|| event["payload"]["message"]["body"].as_str())
        .or_else(|| event["payload"]["content"].as_str())
        .or_else(|| event["body"].as_str())
        .or_else(|| event["content"].as_str())
        .unwrap_or("")
        .to_string()
}

fn extract_actor_from_value(val: &serde_json::Value) -> Option<String> {
    if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(s.to_string());
    }
    let obj = val.as_object()?;
    for key in ["handle", "uri", "id"] {
        if let Some(s) = obj
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    if let Some(username) = obj
        .get("username")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !username.contains('@')
            && !username.contains("://")
            && let Some(domain) = obj
                .get("domain")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            return Some(format!("{username}@{domain}"));
        }
        return Some(username.to_string());
    }
    None
}

fn extract_federated_actor(event: &serde_json::Value) -> String {
    extract_actor_from_value(&event["payload"]["actor"])
        .or_else(|| extract_actor_from_value(&event["payload"]["message"]["sender"]))
        .or_else(|| extract_actor_from_value(&event["payload"]["sender"]))
        .or_else(|| extract_actor_from_value(&event["actor"]))
        .unwrap_or_default()
}

pub fn sanitize_channel_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.trim().trim_start_matches('#').chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch == '-' || ch == '_' || ch == ' ') && !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

pub fn sanitize_guest_handle(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    if trimmed.len() < 2 || trimmed.len() > 24 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return None;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return None;
    }
    if matches!(
        trimmed.as_str(),
        "admin" | "owner" | "system" | "mod" | "moderator" | "root" | "elektrine" | "bot" | "staff" | "support"
    ) {
        return None;
    }
    Some(trimmed)
}

fn token_sha256_hex(token: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(token.as_bytes()))
}

pub fn is_valid_rfc1035_hostname(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('.')
        || domain.ends_with('.')
        || !domain.contains('.')
    {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
    }
    true
}

/// Produces deterministic sorted-key compact JSON matching
/// `Elektrine.Messaging.ArblargSDK.Crypto.canonical_json_payload/1`.
pub fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            let mut out = String::from("{");
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                out.push(':');
                out.push_str(&canonical_json(v));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(arr) => {
            let mut out = String::from("[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_event_signature_payload(
    protocol_id: &str,
    protocol_version: &str,
    event_type: &str,
    event_id: &str,
    origin_domain: &str,
    stream_id: &str,
    sequence: u64,
    sent_at: &str,
    idempotency_key: &str,
    payload: &serde_json::Value,
) -> String {
    format!(
        "{protocol_id}\n{protocol_version}\n{event_type}\n{event_id}\n{origin_domain}\n{stream_id}\n{sequence}\n{sent_at}\n{idempotency_key}\n{}",
        canonical_json(payload)
    )
}

/// Computes the canonical Arblarg 1.0 body digest (raw base64url-nopad SHA-256)
/// matching `Elektrine.Messaging.ArblargSDK.Crypto.body_digest/1`.
pub fn arblarg_body_digest(body: &[u8]) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(body))
}

/// Validates a peer's `/.well-known/_arblarg/1.0` discovery document:
/// requires a matching `domain`, parses `identity.keys` (reading `id` or `key_id`),
/// and verifies `signature` against the advertised signing key when present.
pub fn parse_and_verify_peer_discovery(
    doc: &serde_json::Value,
    expected_domain: &str,
) -> Result<BTreeMap<String, String>, String> {
    let Some(doc_domain) = doc["domain"].as_str().map(str::trim) else {
        return Err("peer discovery missing required domain".to_string());
    };
    if !doc_domain.eq_ignore_ascii_case(expected_domain.trim()) {
        return Err("peer discovery domain mismatch".to_string());
    }
    let mut keys = BTreeMap::new();
    if let Some(arr) = doc["identity"]["keys"].as_array() {
        for k in arr {
            let kid = k["id"].as_str().or_else(|| k["key_id"].as_str());
            let pk = k["public_key"].as_str();
            if let (Some(kid), Some(pk)) = (kid, pk)
                && !kid.trim().is_empty()
                && decode_ed25519_pubkey(pk).is_ok()
            {
                keys.insert(kid.trim().to_string(), pk.trim().to_string());
            }
        }
    }
    if keys.is_empty() {
        return Err("peer discovery returned zero valid keys".to_string());
    }
    if let Some(sig_obj) = doc.get("signature").and_then(|v| v.as_object()) {
        let sig_kid = sig_obj
            .get("key_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "peer discovery signature missing key_id".to_string())?;
        let sig_val = sig_obj
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "peer discovery signature missing value".to_string())?;
        let pk_b64 = keys
            .get(sig_kid)
            .ok_or_else(|| "peer discovery signature key_id not in identity.keys".to_string())?;
        let vk = decode_ed25519_pubkey(pk_b64)?;
        let sig_bytes = BASE64URL_NOPAD
            .decode(sig_val.trim().as_bytes())
            .map_err(|_| "invalid peer discovery signature base64url".to_string())?;
        let sig =
            Signature::from_slice(&sig_bytes).map_err(|_| "invalid peer discovery signature".to_string())?;
        let mut unsigned = doc.clone();
        if let Some(obj) = unsigned.as_object_mut() {
            obj.remove("signature");
        }
        let canonical = canonical_json(&unsigned);
        vk.verify_strict(canonical.as_bytes(), &sig)
            .map_err(|_| "peer discovery signature verification failed".to_string())?;
    }
    Ok(keys)
}

pub fn canonical_request_string(
    domain: &str,
    method: &str,
    path: &str,
    query: &str,
    timestamp: &str,
    content_digest: &str,
    request_id: &str,
) -> String {
    let norm_path = {
        let p = path.trim();
        if p.is_empty() {
            "/".to_string()
        } else if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        }
    };
    let norm_digest = {
        let d = content_digest.trim();
        if d.is_empty() {
            arblarg_body_digest(b"")
        } else {
            d.to_string()
        }
    };
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        domain.trim().to_ascii_lowercase(),
        method.trim().to_ascii_lowercase(),
        norm_path,
        query.trim(),
        timestamp.trim(),
        norm_digest,
        request_id.trim(),
    )
}

pub fn normalize_target_domain(raw: &str) -> String {
    let trimmed = raw.trim();
    let host_only = trimmed
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.');
    host_only.to_ascii_lowercase()
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_request_string_with_target(
    domain: &str,
    method: &str,
    path: &str,
    query: &str,
    timestamp: &str,
    content_digest: &str,
    request_id: &str,
    target_domain: &str,
) -> String {
    let base = canonical_request_string(
        domain,
        method,
        path,
        query,
        timestamp,
        content_digest,
        request_id,
    );
    let norm_target = normalize_target_domain(target_domain);
    if norm_target.is_empty() {
        base
    } else {
        format!("{base}\n{norm_target}")
    }
}

fn decode_ed25519_pubkey(b64: &str) -> Result<VerifyingKey, String> {
    let bytes = BASE64URL_NOPAD
        .decode(b64.as_bytes())
        .map_err(|_| "invalid peer pubkey base64url".to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "invalid peer pubkey length".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|_| "invalid Ed25519 key".to_string())
}

fn generate_identity(domain: &str) -> Result<ArblargIdentity, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("rng failed: {e}"))?;
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let now = unix_now();
    Ok(ArblargIdentity {
        key_id: format!("{domain}#ed25519-{now}"),
        secret_key_b64: BASE64URL_NOPAD.encode(&sk.to_bytes()),
        public_key_b64: BASE64URL_NOPAD.encode(vk.as_bytes()),
        created_at: now,
    })
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => default,
    }
}

fn parse_env_blocked_domains(key: &str) -> BTreeSet<String> {
    std::env::var(key)
        .unwrap_or_default()
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| is_valid_rfc1035_hostname(s))
        .take(256)
        .collect()
}

pub async fn run_server(listen: SocketAddr) -> Result<(), String> {
    let runtime = Arc::new(ArblargRuntime::from_env()?);
    if runtime.voice_relay {
        let port = runtime.voice_port;
        tokio::spawn(async move {
            run_stun_listener(port).await;
        });
    }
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

    fn test_runtime(retention: RetentionMode) -> ArblargRuntime {
        let dir = std::env::temp_dir().join(format!("arblarg-test-{}", uuid::Uuid::new_v4()));
        let store = SealedStoreConfig {
            retention,
            state_root: dir,
        };
        ArblargRuntime::new(
            "chat.guild.test".to_string(),
            "adm-secret-12345".to_string(),
            store,
            true,
            true,
            3478,
            100,
            24,
            true,
            None,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn arblarg_enforces_key_continuity_quarantine_and_schema_envelope() {
        let rt = test_runtime(RetentionMode::RamOnly);

        let sk1 = SigningKey::from_bytes(&[7u8; 32]);
        let pk1 = BASE64URL_NOPAD.encode(sk1.verifying_key().as_bytes());
        let sk2 = SigningKey::from_bytes(&[8u8; 32]);
        let pk2 = BASE64URL_NOPAD.encode(sk2.verifying_key().as_bytes());
        let sk3 = SigningKey::from_bytes(&[9u8; 32]);
        let pk3 = BASE64URL_NOPAD.encode(sk3.verifying_key().as_bytes());

        // Initial trust -> Trusted.
        let mut k1 = BTreeMap::new();
        k1.insert("k1".into(), pk1.clone());
        assert_eq!(
            rt.apply_peer_discovery_keys("elektrine.com", k1).unwrap(),
            PeerTrustState::Trusted
        );

        // Overlapping rotation -> Rotated.
        let mut k12 = BTreeMap::new();
        k12.insert("k1".into(), pk1.clone());
        k12.insert("k2".into(), pk2.clone());
        assert_eq!(
            rt.apply_peer_discovery_keys("elektrine.com", k12).unwrap(),
            PeerTrustState::Rotated
        );

        // Signed inbound event produces full Arblarg 1.0 schema envelope.
        let body = br#"{"stream_id":"general","payload":{"actor":"alice@elektrine.com","body":"hello"}}"#.to_vec();
        let digest = format!("sha-256={}", HEXLOWER.encode(&Sha256::digest(&body)));
        let ts = unix_now().to_string();
        let req_id = "req-001";
        let canonical = canonical_request_string_with_target(
            "elektrine.com",
            "POST",
            "/_arblarg/events",
            "",
            &ts,
            &digest,
            req_id,
            "chat.guild.test",
        );
        let sig = BASE64URL_NOPAD.encode(&sk2.sign(canonical.as_bytes()).to_bytes());
        let mut headers = HashMap::new();
        headers.insert("host".into(), "chat.guild.test".into());
        headers.insert("x-arblarg-target-domain".into(), "chat.guild.test".into());
        headers.insert("x-arblarg-domain".into(), "elektrine.com".into());
        headers.insert("x-arblarg-key-id".into(), "k2".into());
        headers.insert("x-arblarg-timestamp".into(), ts);
        headers.insert("x-arblarg-content-digest".into(), digest);
        headers.insert("x-arblarg-request-id".into(), req_id.into());
        headers.insert("x-arblarg-signature".into(), sig);

        let resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers,
                body,
            })
            .await;
        assert_eq!(resp.status, 200);
        let resp_json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(resp_json["event"]["protocol_version"], "1.0");
        assert!(resp_json["event"]["sent_at"].as_str().unwrap().contains('T'));
        assert_eq!(resp_json["event"]["signature"]["algorithm"], "ed25519");

        // Disjoint key replacement -> quarantined!
        let mut k3 = BTreeMap::new();
        k3.insert("k3".into(), pk3);
        assert!(rt.apply_peer_discovery_keys("elektrine.com", k3).is_err());
        assert_eq!(
            rt.state.read().unwrap_or_else(|e| e.into_inner()).peers["elektrine.com"].state,
            PeerTrustState::QuarantinedReplaced
        );
    }

    #[tokio::test]
    async fn arblarg_serves_chat_prefixed_ui_assets_and_admin_theme() {
        let rt = test_runtime(RetentionMode::RamOnly);

        let chat_resp = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/chat".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(chat_resp.status, 302);
        let chat_loc = chat_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str());
        assert_eq!(chat_loc, Some("https://elektrine.com/chat?join=chat.guild.test"));

        let invite_resp = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/invite/abc123".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(invite_resp.status, 302);
        let invite_loc = invite_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str());
        assert_eq!(
            invite_loc,
            Some("https://elektrine.com/chat?join=chat.guild.test&invite=abc123")
        );

        let js_resp = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/_arblarg/chat.js".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(js_resp.status, 200);

        let css_resp = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/_arblarg/theme.css".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(css_resp.status, 200);

        let body = br#"{"preset":"brutalist","title":"Prefixed Chat"}"#.to_vec();
        let ts = unix_now() as i64;
        let sig = crate::http::compute_admin_hmac_hex(
            "adm-secret-12345",
            "POST",
            "/_arblarg/api/admin/theme",
            ts,
            Some("arblarg-nonce-0001"),
            &body,
        )
        .unwrap();
        let mut headers = HashMap::new();
        headers.insert("authorization".into(), "Bearer adm-secret-12345".into());
        headers.insert("x-elektrine-timestamp".into(), ts.to_string());
        headers.insert("x-elektrine-nonce".into(), "arblarg-nonce-0001".into());
        headers.insert("x-elektrine-signature".into(), sig);
        let theme_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/api/admin/theme".into(),
                query: String::new(),
                headers,
                body,
            })
            .await;
        assert_eq!(theme_resp.status, 200);

        // Live admin config updates retention_hours and blocked_domains
        let cfg_body =
            br#"{"retention_hours":72,"blocked_domains":["Spam.Example.","bad.peer"]}"#.to_vec();
        let cfg_ts = unix_now() as i64;
        let cfg_sig = crate::http::compute_admin_hmac_hex(
            "adm-secret-12345",
            "POST",
            "/_arblarg/api/admin/config",
            cfg_ts,
            Some("arblarg-cfg-nonce-1"),
            &cfg_body,
        )
        .unwrap();
        let mut cfg_headers = HashMap::new();
        cfg_headers.insert("authorization".into(), "Bearer adm-secret-12345".into());
        cfg_headers.insert("x-elektrine-timestamp".into(), cfg_ts.to_string());
        cfg_headers.insert("x-elektrine-nonce".into(), "arblarg-cfg-nonce-1".into());
        cfg_headers.insert("x-elektrine-signature".into(), cfg_sig);
        let cfg_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/api/admin/config".into(),
                query: String::new(),
                headers: cfg_headers,
                body: cfg_body,
            })
            .await;
        assert_eq!(cfg_resp.status, 200);
        let cfg_json: serde_json::Value = serde_json::from_slice(&cfg_resp.body).unwrap();
        assert_eq!(cfg_json["retention_hours"], 72);
        assert!(rt.state.read().unwrap_or_else(|e| e.into_inner()).blocked_domains.contains("spam.example"));
        assert_eq!(
            rt.authorize_federated_event("spam.example", "general", "@bob@spam.example"),
            Err((403, "blocked_domain"))
        );
        assert_eq!(rt.state.read().unwrap_or_else(|e| e.into_inner()).theme.title, "Prefixed Chat");
    }

    #[test]
    fn rfc5389_stun_binding_response_xors_peer_address_correctly() {
        let mut req = [0u8; 20];
        req[0..2].copy_from_slice(&[0x00, 0x01]);
        req[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
        req[8..20].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        let peer: SocketAddr = "203.0.113.7:54321".parse().unwrap();
        let resp = build_stun_binding_response(&req, peer).unwrap();
        assert_eq!(&resp[0..2], &[0x01, 0x01]); // Binding Success
        assert_eq!(&resp[8..20], &req[8..20]); // Matching TxID
        assert_eq!(&resp[20..24], &[0x00, 0x20, 0x00, 0x08]); // XOR-MAPPED-ADDRESS IPv4
        let xport = u16::from_be_bytes([resp[26], resp[27]]);
        assert_eq!(xport ^ 0x2112, 54321);
    }

    #[tokio::test]
    async fn arblarg_rejects_i64_min_ts_invalid_domain_saturated_replay_and_binds_payload_sig() {
        let rt = test_runtime(RetentionMode::RamOnly);
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let pk = BASE64URL_NOPAD.encode(sk.verifying_key().as_bytes());
        let mut keys = BTreeMap::new();
        keys.insert("k1".into(), pk);
        rt.apply_peer_discovery_keys("peer.example", keys).unwrap();

        // M15: RFC 1035 hostname validation.
        assert!(is_valid_rfc1035_hostname("peer.example"));
        assert!(!is_valid_rfc1035_hostname("peer.example."));
        assert!(!is_valid_rfc1035_hostname("peer.example/evil"));
        assert!(!is_valid_rfc1035_hostname("peer.example?x=1"));
        assert!(!is_valid_rfc1035_hostname("peer.example#frag"));
        assert!(!is_valid_rfc1035_hostname("bad host.example"));

        let body = br#"{"stream_id":"general","payload":{"actor":"a@peer.example","body":"hi"}}"#.to_vec();
        let digest = format!("sha-256={}", HEXLOWER.encode(&Sha256::digest(&body)));

        // C5: i64::MIN timestamp fails cleanly without overflow panic.
        let mut headers_min = HashMap::new();
        headers_min.insert("x-arblarg-domain".into(), "peer.example".into());
        headers_min.insert("x-arblarg-key-id".into(), "k1".into());
        headers_min.insert("x-arblarg-timestamp".into(), i64::MIN.to_string());
        headers_min.insert("x-arblarg-content-digest".into(), digest.clone());
        headers_min.insert("x-arblarg-request-id".into(), "req-min".into());
        headers_min.insert("x-arblarg-signature".into(), "AAAA".into());
        let min_res = rt
            .verify_federation_request(&HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: headers_min,
                body: body.clone(),
            })
            .await;
        assert_eq!(min_res.unwrap_err(), "stale request timestamp");

        // M15: invalid x-arblarg-domain rejected before discovery.
        let mut headers_bad_dom = HashMap::new();
        headers_bad_dom.insert("x-arblarg-domain".into(), "evil.com/path#x".into());
        headers_bad_dom.insert("x-arblarg-key-id".into(), "k1".into());
        headers_bad_dom.insert("x-arblarg-timestamp".into(), unix_now().to_string());
        headers_bad_dom.insert("x-arblarg-content-digest".into(), digest.clone());
        headers_bad_dom.insert("x-arblarg-request-id".into(), "req-bad-dom".into());
        headers_bad_dom.insert("x-arblarg-signature".into(), "AAAA".into());
        let bad_dom = rt
            .verify_federation_request(&HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: headers_bad_dom,
                body: body.clone(),
            })
            .await;
        assert_eq!(bad_dom.unwrap_err(), "invalid x-arblarg-domain");

        // M15: append_event signature binds canonical 10-line ArblargSDK envelope + sorted JSON payload.
        let ev = rt.append_event(
            "general".into(),
            "chat.guild.test".into(),
            "alice@chat.guild.test".into(),
            "message.create".into(),
            "signed payload".into(),
        );
        let expected_input = canonical_event_signature_payload(
            &ev.protocol_id,
            &ev.protocol_version,
            &ev.event_type,
            &ev.event_id,
            &ev.origin_domain,
            &ev.stream_id,
            ev.sequence,
            &ev.sent_at,
            &ev.idempotency_key,
            &ev.payload,
        );
        let vk = rt.signing_key().unwrap().verifying_key();
        let sig_bytes = BASE64URL_NOPAD.decode(ev.signature.value.as_bytes()).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        assert!(vk.verify_strict(expected_input.as_bytes(), &sig).is_ok());

        // H10: Replay cache saturation fails closed with 429.
        let now_u = unix_now();
        {
            let mut replays = rt.replay_cache.write().unwrap_or_else(|e| e.into_inner());
            for i in 0..MAX_REPLAY_IDS {
                replays.insert(format!("peer.example:fill-{i}"), now_u);
            }
        }
        let ts = now_u.to_string();
        let req_id = "req-over-cap";
        let canonical = canonical_request_string_with_target(
            "peer.example",
            "POST",
            "/_arblarg/events",
            "",
            &ts,
            &digest,
            req_id,
            "chat.guild.test",
        );
        let sig_b64 = BASE64URL_NOPAD.encode(&sk.sign(canonical.as_bytes()).to_bytes());
        let mut headers_cap = HashMap::new();
        headers_cap.insert("host".into(), "chat.guild.test".into());
        headers_cap.insert("x-arblarg-target-domain".into(), "chat.guild.test".into());
        headers_cap.insert("x-arblarg-domain".into(), "peer.example".into());
        headers_cap.insert("x-arblarg-key-id".into(), "k1".into());
        headers_cap.insert("x-arblarg-timestamp".into(), ts);
        headers_cap.insert("x-arblarg-content-digest".into(), digest);
        headers_cap.insert("x-arblarg-request-id".into(), req_id.into());
        headers_cap.insert("x-arblarg-signature".into(), sig_b64);
        let resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: headers_cap,
                body,
            })
            .await;
        assert_eq!(resp.status, 429);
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
    async fn arblarg_admin_channels_moderation_message_edit_delete_and_export() {
        let rt = test_runtime(RetentionMode::RamOnly);
        let tok = rt.admin_token.clone();

        // Bare Bearer without HMAC signature must be rejected on /api/admin/* endpoints.
        let unsigned_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/api/admin/channels".into(),
                query: String::new(),
                headers: HashMap::from([("authorization".into(), format!("Bearer {tok}"))]),
                body: br#"{"name":"Unsigned"}"#.to_vec(),
            })
            .await;
        assert_eq!(unsigned_resp.status, 401);

        // Create a channel
        let create_body = br#"{"name":"Release Notes","topic":"Shipped changes"}"#.to_vec();
        let create_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/api/admin/channels".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "POST", "/_arblarg/api/admin/channels", &create_body),
                body: create_body,
            })
            .await;
        assert_eq!(create_resp.status, 201);
        let created_json: serde_json::Value = serde_json::from_slice(&create_resp.body).unwrap();
        assert_eq!(created_json["channel"]["id"], "release-notes");

        // Cannot delete #general
        let del_gen = rt
            .handle(HttpRequest {
                method: "DELETE".into(),
                path: "/_arblarg/api/admin/channels/general".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "DELETE", "/_arblarg/api/admin/channels/general", &[]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(del_gen.status, 422);

        // Delete custom channel
        let del_custom = rt
            .handle(HttpRequest {
                method: "DELETE".into(),
                path: "/_arblarg/api/admin/channels/release-notes".into(),
                query: String::new(),
                headers: signed_admin_hdr(
                    &tok,
                    "DELETE",
                    "/_arblarg/api/admin/channels/release-notes",
                    &[],
                ),
                body: Vec::new(),
            })
            .await;
        assert_eq!(del_custom.status, 200);

        // Moderation: ban user & toggle invite_only
        let ban_body = br#"{"action":"ban","handle":"@spammer@evil.example"}"#.to_vec();
        let ban_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/api/admin/moderation".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "POST", "/_arblarg/api/admin/moderation", &ban_body),
                body: ban_body,
            })
            .await;
        assert_eq!(ban_resp.status, 200);
        assert!(rt.is_actor_banned("spammer@evil.example"));

        let invite_body = br#"{"action":"set_invite_only","invite_only":true}"#.to_vec();
        let invite_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/api/admin/moderation".into(),
                query: String::new(),
                headers: signed_admin_hdr(
                    &tok,
                    "POST",
                    "/_arblarg/api/admin/moderation",
                    &invite_body,
                ),
                body: invite_body,
            })
            .await;
        assert_eq!(invite_resp.status, 200);

        // Message edit & delete
        let ev = rt.append_event(
            "general".into(),
            rt.domain.clone(),
            "owner@chat.example.org".into(),
            "message.create".into(),
            "hello".into(),
        );
        let edit_path = format!("/_arblarg/api/admin/messages/{}", ev.event_id);
        let edit_body = br#"{"body":"hello edited"}"#.to_vec();
        let edit_resp = rt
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
        assert_eq!(edit_json["event"]["payload"]["body"], "hello edited");

        let del_path = format!("/_arblarg/api/admin/messages/{}", ev.event_id);
        let del_msg = rt
            .handle(HttpRequest {
                method: "DELETE".into(),
                path: del_path.clone(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "DELETE", &del_path, &[]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(del_msg.status, 200);

        // Health & export endpoints
        let health = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/_arblarg/health".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(health.status, 200);
        let hj: serde_json::Value = serde_json::from_slice(&health.body).unwrap();
        assert_eq!(hj["invite_only"], true);
        assert_eq!(hj["banned_count"], 1);

        let exp = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/_arblarg/api/admin/export".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "GET", "/_arblarg/api/admin/export", &[]),
                body: Vec::new(),
            })
            .await;
        assert_eq!(exp.status, 200);
    }

    #[tokio::test]
    async fn arblarg_guest_registration_posting_invite_only_ban_and_private_channel_guards() {
        let rt = test_runtime(RetentionMode::RamOnly);

        // Add a private channel that guests must not read or post into.
        {
            let mut st = rt.state.write().unwrap_or_else(|e| e.into_inner());
            st.channels.push(ArblargChannel {
                id: "secret-ops".into(),
                name: "secret-ops".into(),
                topic: "Private".into(),
                private: true,
                allowed_actors: BTreeSet::new(),
            });
        }
        let _ = rt.append_event(
            "secret-ops".into(),
            "chat.guild.test".into(),
            "owner@chat.guild.test".into(),
            "message.create".into(),
            "classified".into(),
        );

        // Reserved handle rejected.
        let bad_reg = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/guest/register".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: br#"{"handle":"admin"}"#.to_vec(),
            })
            .await;
        assert_eq!(bad_reg.status, 400);

        // Open registration succeeds.
        let reg = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/guest/register".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: br#"{"handle":"Alice_1"}"#.to_vec(),
            })
            .await;
        assert_eq!(reg.status, 201);
        let reg_json: serde_json::Value = serde_json::from_slice(&reg.body).unwrap();
        assert_eq!(reg_json["handle"], "alice_1");
        assert_eq!(reg_json["actor"], "alice_1@chat.guild.test");
        let token = reg_json["token"].as_str().unwrap().to_string();

        // Duplicate handle rejected.
        let dup = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/guest/register".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: br#"{"handle":"alice_1"}"#.to_vec(),
            })
            .await;
        assert_eq!(dup.status, 409);

        let mut guest_hdr = HashMap::new();
        guest_hdr.insert("authorization".into(), format!("Bearer {token}"));

        // Guest can post to #general.
        let post = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/guest/messages".into(),
                query: String::new(),
                headers: guest_hdr.clone(),
                body: br#"{"room_id":"general","body":"hello from outside elektrine"}"#.to_vec(),
            })
            .await;
        assert_eq!(post.status, 201);

        // Guest cannot post to private channel.
        let priv_post = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/guest/messages".into(),
                query: String::new(),
                headers: guest_hdr.clone(),
                body: br#"{"room_id":"secret-ops","body":"sneaky"}"#.to_vec(),
            })
            .await;
        assert_eq!(priv_post.status, 403);

        // Guest info hides private channel and its messages, includes guest's public message.
        let info = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/_arblarg/guest/info".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(info.status, 200);
        let info_str = String::from_utf8_lossy(&info.body);
        assert!(info_str.contains("hello from outside elektrine"));
        assert!(!info_str.contains("secret-ops"));
        assert!(!info_str.contains("classified"));

        let snap = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/_arblarg/servers/chat.guild.test/snapshot".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(snap.status, 200);
        let snap_str = String::from_utf8_lossy(&snap.body);
        assert!(snap_str.contains("hello from outside elektrine"));
        assert!(!snap_str.contains("secret-ops"));
        assert!(!snap_str.contains("classified"));

        let stream = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/_arblarg/streams/events".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(stream.status, 200);
        let stream_str = String::from_utf8_lossy(&stream.body);
        assert!(stream_str.contains("hello from outside elektrine"));
        assert!(!stream_str.contains("secret-ops"));
        assert!(!stream_str.contains("classified"));

        // Invite-only mode requires the node's invite_code.
        let invite_code = {
            let mut st = rt.state.write().unwrap_or_else(|e| e.into_inner());
            st.invite_only = true;
            st.invite_code.clone()
        };
        let no_inv = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/guest/register".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: br#"{"handle":"bob"}"#.to_vec(),
            })
            .await;
        assert_eq!(no_inv.status, 403);

        let with_inv = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/guest/register".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "handle": "bob",
                    "invite_code": invite_code
                }))
                .unwrap(),
            })
            .await;
        assert_eq!(with_inv.status, 201);

        // Banning blocks existing guest tokens immediately.
        rt.state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .banned_users
            .insert("alice_1@chat.guild.test".into());
        let banned_post = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/guest/messages".into(),
                query: String::new(),
                headers: guest_hdr,
                body: br#"{"room_id":"general","body":"after ban"}"#.to_vec(),
            })
            .await;
        assert_eq!(banned_post.status, 403);
    }

    #[tokio::test]
    async fn arblarg_enforces_private_channel_allowlist_and_actor_domain_on_federated_events() {
        let rt = test_runtime(RetentionMode::RamOnly);
        let sk = SigningKey::from_bytes(&[23u8; 32]);
        let pk = BASE64URL_NOPAD.encode(sk.verifying_key().as_bytes());
        let mut keys = BTreeMap::new();
        keys.insert("k1".into(), pk);
        rt.apply_peer_discovery_keys("peer.example", keys).unwrap();

        // Create private channel with no initial allowed actors.
        let create_ch_body = br#"{"name":"secret-ops","topic":"Private","private":true}"#.to_vec();
        let created = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/api/admin/channels".into(),
                query: String::new(),
                headers: signed_admin_hdr(
                    "adm-secret-12345",
                    "POST",
                    "/_arblarg/api/admin/channels",
                    &create_ch_body,
                ),
                body: create_ch_body,
            })
            .await;
        assert_eq!(created.status, 201);

        let sign_event = |path: &str, req_id: &str, body: &[u8]| {
            let ts = unix_now().to_string();
            let digest = format!("sha-256={}", HEXLOWER.encode(&Sha256::digest(body)));
            let canonical = canonical_request_string_with_target(
                "peer.example",
                "POST",
                path,
                "",
                &ts,
                &digest,
                req_id,
                "chat.guild.test",
            );
            let sig_b64 = BASE64URL_NOPAD.encode(&sk.sign(canonical.as_bytes()).to_bytes());
            let mut h = HashMap::new();
            h.insert("host".into(), "chat.guild.test".into());
            h.insert("x-arblarg-target-domain".into(), "chat.guild.test".into());
            h.insert("x-arblarg-domain".into(), "peer.example".into());
            h.insert("x-arblarg-key-id".into(), "k1".into());
            h.insert("x-arblarg-timestamp".into(), ts);
            h.insert("x-arblarg-content-digest".into(), digest);
            h.insert("x-arblarg-request-id".into(), req_id.into());
            h.insert("x-arblarg-signature".into(), sig_b64);
            h
        };

        // 1. Uninvited actor on peer.example rejected from private channel.
        let priv_body =
            br#"{"stream_id":"secret-ops","payload":{"actor":"alice@peer.example","body":"hi"}}"#;
        let denied = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: sign_event("/_arblarg/events", "req-priv-1", priv_body),
                body: priv_body.to_vec(),
            })
            .await;
        assert_eq!(denied.status, 403);

        // 2. Spoofed cross-domain actor rejected even on public channel.
        let spoof_body =
            br#"{"stream_id":"general","payload":{"actor":"admin@other.example","body":"spoof"}}"#;
        let spoofed = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: sign_event("/_arblarg/events", "req-spoof-1", spoof_body),
                body: spoof_body.to_vec(),
            })
            .await;
        assert_eq!(spoofed.status, 403);

        // 3. Unknown channel slug rejected with 404.
        let ghost_body =
            br#"{"stream_id":"nonexistent","payload":{"actor":"alice@peer.example","body":"hi"}}"#;
        let ghost = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: sign_event("/_arblarg/events", "req-ghost-1", ghost_body),
                body: ghost_body.to_vec(),
            })
            .await;
        assert_eq!(ghost.status, 404);

        // 4. Batch skips unauthorized private channel events.
        let batch_body = br#"{"events":[{"stream_id":"secret-ops","payload":{"actor":"alice@peer.example","body":"nope"}}]}"#;
        let batch_denied = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events/batch".into(),
                query: String::new(),
                headers: sign_event("/_arblarg/events/batch", "req-batch-1", batch_body),
                body: batch_body.to_vec(),
            })
            .await;
        assert_eq!(batch_denied.status, 200);
        let batch_json: serde_json::Value = serde_json::from_slice(&batch_denied.body).unwrap();
        assert_eq!(batch_json["applied"], 0);

        // 5. Invite alice@peer.example via admin PATCH -> allowed, bob still blocked.
        let allow_body = br#"{"add_actor":"@alice@peer.example"}"#.to_vec();
        let allow_res = rt
            .handle(HttpRequest {
                method: "PATCH".into(),
                path: "/_arblarg/api/admin/channels/secret-ops".into(),
                query: String::new(),
                headers: signed_admin_hdr(
                    "adm-secret-12345",
                    "PATCH",
                    "/_arblarg/api/admin/channels/secret-ops",
                    &allow_body,
                ),
                body: allow_body,
            })
            .await;
        assert_eq!(allow_res.status, 200);

        let allowed = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: sign_event("/_arblarg/events", "req-priv-2", priv_body),
                body: priv_body.to_vec(),
            })
            .await;
        assert_eq!(allowed.status, 200);

        let bob_body =
            br#"{"stream_id":"secret-ops","payload":{"actor":"bob@peer.example","body":"nope"}}"#;
        let bob_denied = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: sign_event("/_arblarg/events", "req-priv-3", bob_body),
                body: bob_body.to_vec(),
            })
            .await;
        assert_eq!(bob_denied.status, 403);

        // 6. Revoking alice blocks her again immediately.
        let revoke_body = br#"{"remove_actor":"alice@peer.example"}"#.to_vec();
        let revoke_res = rt
            .handle(HttpRequest {
                method: "PATCH".into(),
                path: "/_arblarg/api/admin/channels/secret-ops".into(),
                query: String::new(),
                headers: signed_admin_hdr(
                    "adm-secret-12345",
                    "PATCH",
                    "/_arblarg/api/admin/channels/secret-ops",
                    &revoke_body,
                ),
                body: revoke_body,
            })
            .await;
        assert_eq!(revoke_res.status, 200);

        let after_revoke = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: sign_event("/_arblarg/events", "req-priv-4", priv_body),
                body: priv_body.to_vec(),
            })
            .await;
        assert_eq!(after_revoke.status, 403);
    }

    #[tokio::test]
    async fn arblarg_sdk_wire_parity_discovery_sync_and_edit_resign() {
        let rt = test_runtime(RetentionMode::RamOnly);
        let tok = rt.admin_token.clone();

        // 1. Discovery document has valid signature, id/key_id, sync endpoint, and no unimplemented schemas.
        let disc = rt.discovery_document();
        assert!(disc["endpoints"].get("sync").is_some());
        assert!(disc["endpoints"].get("schemas").is_none());
        assert!(disc["endpoints"].get("schema_template").is_none());
        let parsed_keys = parse_and_verify_peer_discovery(&disc, "chat.guild.test").unwrap();
        assert_eq!(parsed_keys.len(), 1);

        // Tampered discovery document signature is rejected.
        let mut tampered = disc.clone();
        tampered["features"]["voice_relay"] = serde_json::json!(false);
        assert!(parse_and_verify_peer_discovery(&tampered, "chat.guild.test").is_err());

        // 2. Canonical ArblargSDK raw base64url-nopad content digest & lowercase method accepted.
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = BASE64URL_NOPAD.encode(sk.verifying_key().as_bytes());
        let mut keys = BTreeMap::new();
        keys.insert("sdk-k1".into(), pk);
        rt.apply_peer_discovery_keys("sdk.example", keys).unwrap();

        let body = br#"{"stream_id":"general","payload":{"actor":"alice@sdk.example","body":"from sdk"}}"#;
        let ts = unix_now().to_string();
        let req_id = "sdk-req-1";
        let raw_digest = BASE64URL_NOPAD.encode(&Sha256::digest(body));
        let canonical = format!(
            "sdk.example\npost\n/_arblarg/events\n\n{ts}\n{raw_digest}\n{req_id}\nchat.guild.test"
        );
        let sig_b64 = BASE64URL_NOPAD.encode(&sk.sign(canonical.as_bytes()).to_bytes());
        let mut h = HashMap::new();
        h.insert("host".into(), "chat.guild.test".into());
        h.insert("x-arblarg-target-domain".into(), "chat.guild.test".into());
        h.insert("x-arblarg-domain".into(), "sdk.example".into());
        h.insert("x-arblarg-key-id".into(), "sdk-k1".into());
        h.insert("x-arblarg-timestamp".into(), ts);
        h.insert("x-arblarg-content-digest".into(), raw_digest);
        h.insert("x-arblarg-request-id".into(), req_id.into());
        h.insert("x-arblarg-signature".into(), sig_b64);

        let accepted = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: h,
                body: body.to_vec(),
            })
            .await;
        assert_eq!(accepted.status, 200);
        let accepted_json: serde_json::Value = serde_json::from_slice(&accepted.body).unwrap();
        let event_id = accepted_json["event"]["event_id"].as_str().unwrap().to_string();

        // 3. GET /_arblarg/sync serves public event log alias.
        let sync_resp = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/_arblarg/sync".into(),
                query: "since=0&limit=50".into(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(sync_resp.status, 200);
        let sync_json: serde_json::Value = serde_json::from_slice(&sync_resp.body).unwrap();
        assert_eq!(sync_json["events"].as_array().unwrap().len(), 1);

        // 4. PATCH /_arblarg/api/admin/messages/:id re-signs the event envelope.
        let edit_path = format!("/_arblarg/api/admin/messages/{event_id}");
        let edit_body = br#"{"body":"edited via admin"}"#.to_vec();
        let edit_resp = rt
            .handle(HttpRequest {
                method: "PATCH".into(),
                path: edit_path.clone(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "PATCH", &edit_path, &edit_body),
                body: edit_body,
            })
            .await;
        assert_eq!(edit_resp.status, 200);
        let st = rt.state.read().unwrap_or_else(|e| e.into_inner());
        let edited = st.events.iter().find(|e| e.event_id == event_id).unwrap();
        assert_eq!(edited.payload["body"], "edited via admin");
        let resign_input = canonical_event_signature_payload(
            &edited.protocol_id,
            &edited.protocol_version,
            &edited.event_type,
            &edited.event_id,
            &edited.origin_domain,
            &edited.stream_id,
            edited.sequence,
            &edited.sent_at,
            &edited.idempotency_key,
            &edited.payload,
        );
        let vk = rt.signing_key().unwrap().verifying_key();
        let sig_bytes = BASE64URL_NOPAD.decode(edited.signature.value.as_bytes()).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        assert!(vk.verify_strict(resign_input.as_bytes(), &sig).is_ok());
    }

    #[tokio::test]
    async fn arblarg_persists_live_theme_across_sealed_nvme_restart() {
        let dir = std::env::temp_dir().join(format!("arblarg-persist-{}", uuid::Uuid::new_v4()));
        let env_theme = ThemeConfig::from_json_slice(br#"{"preset":"noir","title":"Boot Title"}"#).unwrap();

        {
            let store = SealedStoreConfig {
                retention: RetentionMode::SealedNvme,
                state_root: dir.clone(),
            };
            let rt = ArblargRuntime::new(
                "chat.guild.test".into(),
                "adm-secret-12345".into(),
                store,
                true,
                false,
                3478,
                100,
                24,
                true,
                Some(env_theme.clone()),
            )
            .unwrap();
            assert_eq!(rt.state.read().unwrap_or_else(|e| e.into_inner()).theme.title, "Boot Title");

            let body = br#"{"preset":"paper","title":"Live Updated Title"}"#.to_vec();
            let resp = rt
                .handle(HttpRequest {
                    method: "POST".into(),
                    path: "/_arblarg/api/admin/theme".into(),
                    query: String::new(),
                    headers: signed_admin_hdr("adm-secret-12345", "POST", "/_arblarg/api/admin/theme", &body),
                    body,
                })
                .await;
            assert_eq!(resp.status, 200);
        }

        // Restart with the original boot env_theme: persisted live theme must win.
        let store2 = SealedStoreConfig {
            retention: RetentionMode::SealedNvme,
            state_root: dir.clone(),
        };
        let rt2 = ArblargRuntime::new(
            "chat.guild.test".into(),
            "adm-secret-12345".into(),
            store2,
            true,
            false,
            3478,
            100,
            24,
            true,
            Some(env_theme),
        )
        .unwrap();
        assert_eq!(rt2.state.read().unwrap_or_else(|e| e.into_inner()).theme.title, "Live Updated Title");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn federated_event_auth_rejects_domainless_actor_ids_even_when_in_allowlist_or_moderators() {
        let rt = test_runtime(RetentionMode::RamOnly);
        {
            let mut st = rt.state.write().unwrap_or_else(|e| e.into_inner());
            st.moderators.insert("alice".to_string());
            st.channels.push(ArblargChannel {
                id: "secret-room".to_string(),
                name: "secret-room".to_string(),
                topic: "Private".to_string(),
                private: true,
                allowed_actors: BTreeSet::from([
                    "alice".to_string(),
                    "bob@peer.example".to_string(),
                    "https://peer.example/users/carol".to_string(),
                ]),
            });
        }

        // Domainless actor IDs MUST be rejected on BOTH private and public channels.
        for bad_actor in [
            "alice",
            "@alice",
            "",
            "alice@",
            "@peer.example",
            "http://peer.example/users/alice",
            "https://peer.example/",
        ] {
            assert_eq!(
                rt.authorize_federated_event("peer.example", "secret-room", bad_actor),
                Err((403, "actor_domain_required")),
                "domainless/invalid actor '{bad_actor}' must be rejected on private channel"
            );
            assert_eq!(
                rt.authorize_federated_event("peer.example", "general", bad_actor),
                Err((403, "actor_domain_required")),
                "domainless/invalid actor '{bad_actor}' must be rejected on public channel"
            );
        }

        // Cross-domain HTTPS actor URI must be rejected with actor_domain_mismatch.
        assert_eq!(
            rt.authorize_federated_event(
                "evil.example",
                "secret-room",
                "https://peer.example/users/carol"
            ),
            Err((403, "actor_domain_mismatch"))
        );

        // Explicit matching user@domain and https://domain/... actor IDs succeed when allowlisted.
        assert_eq!(
            rt.authorize_federated_event("peer.example", "secret-room", "@bob@peer.example"),
            Ok(())
        );
        assert_eq!(
            rt.authorize_federated_event(
                "peer.example",
                "secret-room",
                "https://peer.example/users/carol"
            ),
            Ok(())
        );
    }

    #[tokio::test]
    async fn m23_target_domain_binding_blocks_cross_node_replay_and_host_mismatch() {
        let rt_a = test_runtime(RetentionMode::RamOnly);
        let dir_b = std::env::temp_dir().join(format!("arblarg-m23-b-{}", uuid::Uuid::new_v4()));
        let rt_b = ArblargRuntime::new(
            "other.guild.test".to_string(),
            "adm-secret-12345".to_string(),
            SealedStoreConfig {
                retention: RetentionMode::RamOnly,
                state_root: dir_b,
            },
            true,
            true,
            3478,
            100,
            24,
            true,
            None,
        )
        .unwrap();

        let sk = SigningKey::from_bytes(&[77u8; 32]);
        let pk = BASE64URL_NOPAD.encode(sk.verifying_key().as_bytes());
        let mut keys = BTreeMap::new();
        keys.insert("k1".into(), pk);
        rt_a.apply_peer_discovery_keys("peer.example", keys.clone())
            .unwrap();
        rt_b.apply_peer_discovery_keys("peer.example", keys)
            .unwrap();

        let body = br#"{"stream_id":"general","payload":{"actor":"alice@peer.example","body":"hi"}}"#
            .to_vec();
        let digest = BASE64URL_NOPAD.encode(&Sha256::digest(&body));
        let ts = unix_now().to_string();
        let req_id = "m23-req-1";

        let canonical_a = canonical_request_string_with_target(
            "peer.example",
            "POST",
            "/_arblarg/events",
            "",
            &ts,
            &digest,
            req_id,
            "chat.guild.test",
        );
        let sig_a = BASE64URL_NOPAD.encode(&sk.sign(canonical_a.as_bytes()).to_bytes());

        let mut base_headers = HashMap::new();
        base_headers.insert("x-arblarg-domain".into(), "peer.example".into());
        base_headers.insert("x-arblarg-key-id".into(), "k1".into());
        base_headers.insert("x-arblarg-timestamp".into(), ts.clone());
        base_headers.insert("x-arblarg-content-digest".into(), digest.clone());
        base_headers.insert("x-arblarg-request-id".into(), req_id.into());
        base_headers.insert("x-arblarg-signature".into(), sig_a.clone());

        // 1. Missing both Host and x-arblarg-target-domain is rejected.
        let missing_err = rt_a
            .verify_federation_request(&HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: base_headers.clone(),
                body: body.clone(),
            })
            .await
            .unwrap_err();
        assert_eq!(missing_err, "missing host or x-arblarg-target-domain");

        // 2. Mismatched Host header is rejected.
        let mut bad_host = base_headers.clone();
        bad_host.insert("host".into(), "other.guild.test".into());
        let host_err = rt_a
            .verify_federation_request(&HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: bad_host,
                body: body.clone(),
            })
            .await
            .unwrap_err();
        assert_eq!(host_err, "host header does not match local arblarg domain");

        // 3. Valid request bound to chat.guild.test succeeds on rt_a.
        let mut valid_headers = base_headers.clone();
        valid_headers.insert("host".into(), "chat.guild.test:443".into());
        valid_headers.insert("x-arblarg-target-domain".into(), "chat.guild.test".into());
        assert_eq!(
            rt_a.verify_federation_request(&HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: valid_headers,
                body: body.clone(),
            })
            .await
            .unwrap(),
            "peer.example"
        );

        // 4. Replaying sig_a to rt_b (other.guild.test) fails even after rewriting Host & target header.
        let mut replayed_to_b = base_headers;
        replayed_to_b.insert("host".into(), "other.guild.test".into());
        replayed_to_b.insert("x-arblarg-target-domain".into(), "other.guild.test".into());
        let replay_err = rt_b
            .verify_federation_request(&HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: replayed_to_b,
                body,
            })
            .await
            .unwrap_err();
        assert_eq!(replay_err, "request signature verification failed");
    }

    #[test]
    fn c3_normalize_channel_id_handles_slugs_prefixes_and_federated_uris() {
        assert_eq!(normalize_channel_id("general"), "general");
        assert_eq!(normalize_channel_id("  General  "), "general");
        assert_eq!(normalize_channel_id("channel:general"), "general");
        assert_eq!(normalize_channel_id("CHANNEL:secret-ops"), "secret-ops");
        assert_eq!(
            normalize_channel_id("channel:https://chat.guild.test/_arblarg/channels/general"),
            "general"
        );
        assert_eq!(
            normalize_channel_id("channel:https://chat.guild.test/_arblarg/channels/general/"),
            "general"
        );
        assert_eq!(
            normalize_channel_id("https://chat.guild.test/_arblarg/channels/release-notes"),
            "release-notes"
        );
        assert_eq!(
            normalize_channel_id("https://chat.guild.test/_arblarg/channels/release%2Dnotes/?tab=1#top"),
            "release-notes"
        );
        assert_eq!(normalize_channel_id("https://chat.guild.test/"), "");
        assert_eq!(normalize_channel_id("https://chat.guild.test"), "");
        assert_eq!(normalize_channel_id("channel:"), "");
        assert_eq!(normalize_channel_id(""), "");
    }

    #[tokio::test]
    async fn c3_elixir_federated_events_and_batch_results_enforce_allowlist_and_bans() {
        let rt = test_runtime(RetentionMode::RamOnly);
        let sk = SigningKey::from_bytes(&[55u8; 32]);
        let pk = BASE64URL_NOPAD.encode(sk.verifying_key().as_bytes());
        let mut keys = BTreeMap::new();
        keys.insert("elx-k1".into(), pk);
        rt.apply_peer_discovery_keys("elektrine.com", keys).unwrap();

        {
            let mut st = rt.state.write().unwrap_or_else(|e| e.into_inner());
            st.channels.push(ArblargChannel {
                id: "secret-ops".into(),
                name: "secret-ops".into(),
                topic: "Private".into(),
                private: true,
                allowed_actors: BTreeSet::from(["alice@elektrine.com".to_string()]),
            });
            st.banned_users.insert("banned@elektrine.com".to_string());
        }

        let sign_req = |path: &str, req_id: &str, body: &[u8]| {
            let ts = unix_now().to_string();
            let digest = arblarg_body_digest(body);
            let canonical = canonical_request_string_with_target(
                "elektrine.com",
                "POST",
                path,
                "",
                &ts,
                &digest,
                req_id,
                "chat.guild.test",
            );
            let sig_b64 = BASE64URL_NOPAD.encode(&sk.sign(canonical.as_bytes()).to_bytes());
            let mut h = HashMap::new();
            h.insert("host".into(), "chat.guild.test".into());
            h.insert("x-arblarg-target-domain".into(), "chat.guild.test".into());
            h.insert("x-arblarg-domain".into(), "elektrine.com".into());
            h.insert("x-arblarg-key-id".into(), "elx-k1".into());
            h.insert("x-arblarg-timestamp".into(), ts);
            h.insert("x-arblarg-content-digest".into(), digest);
            h.insert("x-arblarg-request-id".into(), req_id.into());
            h.insert("x-arblarg-signature".into(), sig_b64);
            h
        };

        // 1. Single POST /_arblarg/events with Elixir nested message.content + message.sender.handle
        //    and full federated stream URI.
        let elixir_single = serde_json::to_vec(&serde_json::json!({
            "protocol": "arblarg",
            "protocol_id": "arblarg",
            "protocol_version": "1.0",
            "event_id": "ev-elixir-single-1",
            "event_type": "message.create",
            "origin_domain": "elektrine.com",
            "stream_id": "channel:https://chat.guild.test/_arblarg/channels/general",
            "sequence": 1,
            "sent_at": format_rfc3339(unix_now()),
            "idempotency_key": "idem-single-1",
            "payload": {
                "refs": {
                    "channel_id": "https://chat.guild.test/_arblarg/channels/general"
                },
                "message": {
                    "id": "https://elektrine.com/_arblarg/messages/100",
                    "content": "hello from elektrine web",
                    "message_type": "text",
                    "sender": {
                        "id": "https://elektrine.com/users/alice",
                        "uri": "https://elektrine.com/users/alice",
                        "username": "alice",
                        "display_name": "Alice",
                        "domain": "elektrine.com",
                        "handle": "alice@elektrine.com"
                    }
                }
            }
        }))
        .unwrap();

        let single_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: sign_req("/_arblarg/events", "req-elx-1", &elixir_single),
                body: elixir_single.clone(),
            })
            .await;
        assert_eq!(single_resp.status, 200);
        let single_json: serde_json::Value = serde_json::from_slice(&single_resp.body).unwrap();
        assert_eq!(single_json["status"], "applied");
        assert_eq!(single_json["event"]["stream_id"], "general");
        assert_eq!(single_json["event"]["payload"]["body"], "hello from elektrine web");
        assert_eq!(single_json["event"]["payload"]["actor"], "alice@elektrine.com");

        // Snapshot exposes the normalized federated message.
        let snap = rt
            .handle(HttpRequest {
                method: "GET".into(),
                path: "/_arblarg/servers/chat.guild.test/snapshot".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(snap.status, 200);
        let snap_json: serde_json::Value = serde_json::from_slice(&snap.body).unwrap();
        assert_eq!(snap_json["events"].as_array().unwrap().len(), 1);
        assert_eq!(
            snap_json["events"][0]["payload"]["body"],
            "hello from elektrine web"
        );

        // Re-delivering the same event_id returns status=duplicate and does not duplicate state.
        let dup_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: sign_req("/_arblarg/events", "req-elx-1-dup", &elixir_single),
                body: elixir_single,
            })
            .await;
        assert_eq!(dup_resp.status, 200);
        let dup_json: serde_json::Value = serde_json::from_slice(&dup_resp.body).unwrap();
        assert_eq!(dup_json["status"], "duplicate");
        assert_eq!(rt.state.read().unwrap_or_else(|e| e.into_inner()).events.len(), 1);

        // 2. Single POST /_arblarg/events with banned user in nested sender is rejected with 403.
        let banned_single = serde_json::to_vec(&serde_json::json!({
            "event_id": "ev-elixir-banned-1",
            "event_type": "message.create",
            "stream_id": "channel:https://chat.guild.test/_arblarg/channels/general",
            "payload": {
                "message": {
                    "content": "should be blocked",
                    "sender": {
                        "handle": "banned@elektrine.com"
                    }
                }
            }
        }))
        .unwrap();
        let banned_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: sign_req("/_arblarg/events", "req-elx-banned", &banned_single),
                body: banned_single,
            })
            .await;
        assert_eq!(banned_resp.status, 403);
        let banned_json: serde_json::Value = serde_json::from_slice(&banned_resp.body).unwrap();
        assert_eq!(banned_json["error"], "actor_banned");

        // 3. POST /_arblarg/events/batch returns per-event results matching Elixir Delivery expectations.
        let batch_body = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "batch_id": "batch-1",
            "events": [
                {
                    "event_id": "ev-batch-ok-pub",
                    "event_type": "message.create",
                    "stream_id": "channel:https://chat.guild.test/_arblarg/channels/general/",
                    "payload": {
                        "message": {
                            "content": "public batch message",
                            "sender": {
                                "uri": "https://elektrine.com/users/carol"
                            }
                        }
                    }
                },
                {
                    "event_id": "ev-elixir-single-1",
                    "event_type": "message.create",
                    "stream_id": "channel:general",
                    "payload": {
                        "message": {
                            "content": "duplicate event",
                            "sender": {
                                "handle": "alice@elektrine.com"
                            }
                        }
                    }
                },
                {
                    "event_id": "ev-batch-ok-priv",
                    "event_type": "message.create",
                    "stream_id": "channel:https://chat.guild.test/_arblarg/channels/secret-ops",
                    "payload": {
                        "message": {
                            "content": "allowed private message",
                            "sender": {
                                "handle": "alice@elektrine.com"
                            }
                        }
                    }
                },
                {
                    "event_id": "ev-batch-deny-priv",
                    "event_type": "message.create",
                    "stream_id": "channel:https://chat.guild.test/_arblarg/channels/secret-ops",
                    "payload": {
                        "message": {
                            "content": "uninvited private message",
                            "sender": {
                                "handle": "bob@elektrine.com"
                            }
                        }
                    }
                },
                {
                    "event_id": "ev-batch-deny-banned",
                    "event_type": "message.create",
                    "stream_id": "https://chat.guild.test/_arblarg/channels/general",
                    "payload": {
                        "message": {
                            "content": "banned batch message",
                            "sender": {
                                "username": "banned",
                                "domain": "elektrine.com"
                            }
                        }
                    }
                },
                {
                    "event_id": "ev-batch-deny-spoof",
                    "event_type": "message.create",
                    "stream_id": "channel:general",
                    "payload": {
                        "message": {
                            "content": "spoofed domain",
                            "sender": {
                                "handle": "mallory@other.example"
                            }
                        }
                    }
                }
            ]
        }))
        .unwrap();

        let batch_resp = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events/batch".into(),
                query: String::new(),
                headers: sign_req("/_arblarg/events/batch", "req-elx-batch-1", &batch_body),
                body: batch_body,
            })
            .await;
        assert_eq!(batch_resp.status, 200);
        let batch_json: serde_json::Value = serde_json::from_slice(&batch_resp.body).unwrap();
        assert_eq!(batch_json["ok"], true);
        assert_eq!(batch_json["applied"], 2);
        assert_eq!(batch_json["rejected"], 3);

        let results = batch_json["results"].as_array().unwrap();
        assert_eq!(results.len(), 6);
        assert_eq!(results[0]["event_id"], "ev-batch-ok-pub");
        assert_eq!(results[0]["status"], "applied");
        assert_eq!(results[1]["event_id"], "ev-elixir-single-1");
        assert_eq!(results[1]["status"], "duplicate");
        assert_eq!(results[2]["event_id"], "ev-batch-ok-priv");
        assert_eq!(results[2]["status"], "applied");
        assert_eq!(results[3]["event_id"], "ev-batch-deny-priv");
        assert_eq!(results[3]["status"], "rejected");
        assert_eq!(results[3]["reason"], "private_channel");
        assert_eq!(results[4]["event_id"], "ev-batch-deny-banned");
        assert_eq!(results[4]["status"], "rejected");
        assert_eq!(results[4]["reason"], "actor_banned");
        assert_eq!(results[5]["event_id"], "ev-batch-deny-spoof");
        assert_eq!(results[5]["status"], "rejected");
        assert_eq!(results[5]["reason"], "actor_domain_mismatch");

        // Verify stored events have normalized stream_ids and extracted bodies/actors.
        let st = rt.state.read().unwrap_or_else(|e| e.into_inner());
        assert_eq!(st.events.len(), 3);
        assert_eq!(st.events[1].stream_id, "general");
        assert_eq!(st.events[1].payload["body"], "public batch message");
        assert_eq!(
            st.events[1].payload["actor"],
            "https://elektrine.com/users/carol"
        );
        assert_eq!(st.events[2].stream_id, "secret-ops");
        assert_eq!(st.events[2].payload["body"], "allowed private message");
        assert_eq!(st.events[2].payload["actor"], "alice@elektrine.com");
    }

    #[tokio::test]
    async fn l4_arblarg_recovers_from_poisoned_rwlock_without_panicking() {
        let rt = Arc::new(test_runtime(RetentionMode::RamOnly));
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
                path: "/_arblarg/health".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            })
            .await;
        assert_eq!(resp.status, 200);
        assert!(!rt.is_actor_banned("alice@example.test"));
    }

    #[tokio::test]
    async fn m03_invite_only_disables_tofu_and_requires_explicit_peering() {
        let rt = test_runtime(RetentionMode::RamOnly);
        {
            let mut st = rt.state.write().unwrap();
            st.invite_only = true;
        }

        // 1. Unknown domain cannot resolve via TOFU when invite_only is enabled.
        let resolve_err = rt.resolve_peer_key("stranger.example", "k1").await.unwrap_err();
        assert!(
            resolve_err.contains("invite_only"),
            "expected invite_only rejection on resolve_peer_key, got: {resolve_err}"
        );

        // 2. Unknown domain is rejected by authorize_federated_event.
        assert_eq!(
            rt.authorize_federated_event("stranger.example", "general", "@mallory@stranger.example"),
            Err((403, "invite_only_peer_required"))
        );

        // 3. Unknown domain federation request fails closed without inserting into st.peers.
        let stranger_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let body = br#"{"room_id":"general","actor":"@mallory@stranger.example","body":"hi"}"#.to_vec();
        let ts = unix_now().to_string();
        let digest = BASE64URL_NOPAD.encode(&Sha256::digest(&body));
        let req_id = "req-m03-stranger-1";
        let target = normalize_target_domain(&rt.domain);
        let canonical = canonical_request_string_with_target(
            "stranger.example",
            "POST",
            "/_arblarg/events",
            "",
            &ts,
            &digest,
            req_id,
            &target,
        );
        let sig = BASE64URL_NOPAD.encode(&stranger_sk.sign(canonical.as_bytes()).to_bytes());
        let mut hdrs = HashMap::new();
        hdrs.insert("host".into(), rt.domain.clone());
        hdrs.insert("x-arblarg-domain".into(), "stranger.example".into());
        hdrs.insert("x-arblarg-key-id".into(), "k1".into());
        hdrs.insert("x-arblarg-timestamp".into(), ts.clone());
        hdrs.insert("x-arblarg-content-digest".into(), digest.clone());
        hdrs.insert("x-arblarg-request-id".into(), req_id.into());
        hdrs.insert("x-arblarg-signature".into(), sig);

        let verify_err = rt
            .verify_federation_request(&HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: hdrs,
                body: body.clone(),
            })
            .await
            .unwrap_err();
        assert!(
            verify_err.contains("invite_only"),
            "expected invite_only rejection on verify_federation_request, got: {verify_err}"
        );
        assert!(
            !rt.state.read().unwrap().peers.contains_key("stranger.example"),
            "unknown domain must never be auto-inserted into peers under invite_only"
        );

        // 4. Explicitly peered domain succeeds on verify_federation_request and authorize_federated_event.
        let friend_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let mut friend_keys = BTreeMap::new();
        friend_keys.insert(
            "k-friend".to_string(),
            BASE64URL_NOPAD.encode(friend_sk.verifying_key().as_bytes()),
        );
        rt.apply_peer_discovery_keys("friend.example", friend_keys)
            .unwrap();

        let friend_body =
            br#"{"room_id":"general","actor":"@alice@friend.example","body":"hello"}"#.to_vec();
        let friend_digest = BASE64URL_NOPAD.encode(&Sha256::digest(&friend_body));
        let friend_req_id = "req-m03-friend-1";
        let friend_canonical = canonical_request_string_with_target(
            "friend.example",
            "POST",
            "/_arblarg/events",
            "",
            &ts,
            &friend_digest,
            friend_req_id,
            &target,
        );
        let friend_sig =
            BASE64URL_NOPAD.encode(&friend_sk.sign(friend_canonical.as_bytes()).to_bytes());
        let mut friend_hdrs = HashMap::new();
        friend_hdrs.insert("host".into(), rt.domain.clone());
        friend_hdrs.insert("x-arblarg-domain".into(), "friend.example".into());
        friend_hdrs.insert("x-arblarg-key-id".into(), "k-friend".into());
        friend_hdrs.insert("x-arblarg-timestamp".into(), ts);
        friend_hdrs.insert("x-arblarg-content-digest".into(), friend_digest);
        friend_hdrs.insert("x-arblarg-request-id".into(), friend_req_id.into());
        friend_hdrs.insert("x-arblarg-signature".into(), friend_sig);

        let verified = rt
            .verify_federation_request(&HttpRequest {
                method: "POST".into(),
                path: "/_arblarg/events".into(),
                query: String::new(),
                headers: friend_hdrs,
                body: friend_body,
            })
            .await
            .unwrap();
        assert_eq!(verified, "friend.example");
        assert_eq!(
            rt.authorize_federated_event("friend.example", "general", "@alice@friend.example"),
            Ok(())
        );
    }
}
