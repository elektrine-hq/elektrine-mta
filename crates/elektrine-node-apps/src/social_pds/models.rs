use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostAttachment {
    pub url: String,
    #[serde(default = "default_media_type")]
    pub media_type: String,
    #[serde(default)]
    pub alt: String,
}

pub(super) fn default_media_type() -> String {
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
