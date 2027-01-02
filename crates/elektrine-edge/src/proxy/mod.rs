use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use elektrine_core::ohttp::{
    decapsulate_request, decode_bhttp_request, encode_bhttp_response,
    encapsulate_response_deterministic, pad_to_bucket, BhttpResponse, OHTTP_RESPONSE_NONCE_LEN,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::atomine::{
    cookie_scope, embedded_asset, parse_form_urlencoded, safe_return_to, AdaptiveAtomineGate,
    AtomineEdgeGate, PowAlgorithm, SolvedGateMode, ATOMINE_CLEARANCE_TTL_SECS,
    ATOMINE_COOKIE_NAME, ATOMINE_VERIFY_PATH,
};
use crate::attest::EdgeRuntimeIdentity;
use crate::cache::{EdgeResponseCache, DEFAULT_CACHE_MAX_BYTES, MAX_CACHE_ENTRY_BYTES};
use crate::config_sync::{EdgeMetrics, OriginEntry, SharedOriginTable};
use crate::edge_intel::{canonical_ip, EdgeIntelTable, PeerClassification};
use crate::masque::{bridge_capsule_udp_stream, parse_masque_udp_path, MasqueConfig};
use crate::attested_rln::{AttestedRlnVerifier, EdgeRlnOutcome};
use crate::rules::{
    evaluate_rules_with_context, has_suspicious_path_pattern, AtomineGateMode, DenyReason,
    EdgeRateLimiter, EdgeRuleEntry, HeaderRewrites, RuleOutcome, WafRequestContext,
};
use crate::source_token::{
    ConnProto, ConnSourceMap, EdgeSourceHasher, EDGE_LOCAL_PORT_HEADER, EDGE_LOCAL_PROTO_HEADER,
    EDGE_SOURCE_AUTH_HEADER, EDGE_SOURCE_HEADER,
};
use crate::ssrf;
use crate::threshold_tls::DynamicThresholdP256CertResolver;
use crate::unfurl::{self, UnfurlConfig, UnfurlRequest, MAX_UNFURL_REQ_BYTES};

const MAX_HTTP_HEAD_BYTES: usize = 32 * 1024;
const MAX_CLIENT_HTTP_HEAD_BYTES: usize = 448 * 1024;
const MAX_OHTTP_BODY_BYTES: usize = 512 * 1024;
const MAX_SPLIT_XOR_BODY_BYTES: usize = 8 * 1024 * 1024 + 65_536;
const EMPTY_BODY_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const EDGE_SPLIT_TAG_HEADER: &str = "x-elektrine-split-edge";
const EDGE_SPLIT_TAG_AUTH_HEADER: &str = "x-elektrine-split-edge-auth";
const MAX_FORM_BODY_BYTES: usize = 8 * 1024;
const MAX_PROXY_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const CLIENT_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_HEAD_TIMEOUT: Duration = Duration::from_secs(60);
const UPSTREAM_BHTTP_READ_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_MAX_CONNECTIONS: usize = 2048;
const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const RL_RULE_UNFURL: u64 = u64::MAX - 1;
const RL_RULE_OHTTP: u64 = u64::MAX - 2;
const RL_RULE_EXEMPT_DEFAULT: u64 = u64::MAX - 3;
const RL_RULE_LINK_PREVIEW_BOT: u64 = u64::MAX - 4;
const RL_RULE_SEO_CRAWLER: u64 = u64::MAX - 5;
const RL_RULE_ATOMINE_VERIFY: u64 = u64::MAX - 6;
const RL_RULE_ATOMINE_VERIFY_GLOBAL: u64 = u64::MAX - 7;
const RL_RULE_PIR_QUERY: u64 = u64::MAX - 8;
const RL_RULE_OHTTP_RELAY: u64 = u64::MAX - 9;
const RL_RULE_LINK_PREVIEW_BOT_GLOBAL: u64 = u64::MAX - 10;
const DEFAULT_UNFURL_RATE_LIMIT_PER_MIN: u64 = 30;
const DEFAULT_OHTTP_RATE_LIMIT_PER_MIN: u64 = 120;
const DEFAULT_EXEMPT_RATE_LIMIT_PER_MIN: u64 = 300;
const DEFAULT_LINK_PREVIEW_RATE_LIMIT_PER_MIN: u64 = 15;
const DEFAULT_SEO_CRAWLER_RATE_LIMIT_PER_MIN: u64 = 60;
const DEFAULT_ATOMINE_VERIFY_RATE_LIMIT_PER_MIN: u64 = 30;
const DEFAULT_PIR_QUERY_RATE_LIMIT_PER_MIN: u64 = 60;
const LINK_PREVIEW_CACHE_TTL_SECS: u64 = 300;
const MAX_LINK_PREVIEW_HTML_BYTES: usize = 512 * 1024;
const MAX_LINK_PREVIEW_IMAGE_BYTES: usize = 4 * 1024 * 1024;


mod http;
mod ohttp;
mod preview;
mod tls;

pub use http::{forward_http, forward_http_with_timeouts, strip_client_ip_headers};
pub use preview::IpCidr;
pub use tls::{
    build_insecure_tls_connector, build_tls_connector, derive_split_edge_key,
    sign_origin_auth_header, sign_split_edge_auth_header, sign_split_edge_auth_header_with_nonce,
};

use http::*;
use ohttp::*;
use preview::*;
use tls::*;


pub type SharedRuntimeIdentity = Arc<RwLock<Arc<EdgeRuntimeIdentity>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeProxyError;

impl From<()> for EdgeProxyError {
    fn from(_: ()) -> Self {
        Self
    }
}

const IP_STRIP_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    EDGE_SOURCE_HEADER,
    EDGE_SOURCE_AUTH_HEADER,
    EDGE_LOCAL_PORT_HEADER,
    EDGE_LOCAL_PROTO_HEADER,
    EDGE_SPLIT_TAG_HEADER,
    EDGE_SPLIT_TAG_AUTH_HEADER,
];

/// Browser fingerprinting headers stripped on Elektrine platform traffic before
/// forwarding to origin (verifiable non-logging inside the SEV-SNP gateway).
const FINGERPRINT_STRIP_HEADERS: &[&str] = &[
    "user-agent",
    "accept-language",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-ch-ua-platform-version",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-full-version",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-model",
    "sec-ch-ua-wow64",
    "dnt",
    "sec-gpc",
    "viewport-width",
    "device-memory",
    "dpr",
    "save-data",
];

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
];

const UNTRUSTED_ROUTING_HEADERS: &[&str] = &[
    "x-original-url",
    "x-rewrite-url",
    "x-host",
    "x-forwarded-server",
    "x-forwarded-scheme",
    "x-forwarded-port",
    "x-elektrine-circuit-id",
    "x-elektrine-circuit-auth",
    "x-elektrine-tls-fingerprint",
    EDGE_SOURCE_HEADER,
    EDGE_SOURCE_AUTH_HEADER,
    EDGE_LOCAL_PORT_HEADER,
    EDGE_LOCAL_PROTO_HEADER,
    EDGE_SPLIT_TAG_HEADER,
    EDGE_SPLIT_TAG_AUTH_HEADER,
];

/// Universal RFC / edge-plumbing / syndication feed paths exempted from Atomine JS PoW across all origins.
const UNIVERSAL_ATOMINE_EXEMPT_PATHS: &[&str] = &[
    "/health",
    "/robots.txt",
    "/llms.txt",
    "/site.webmanifest",
    "/sitemap.xml",
    "/favicon.ico",
    "/favicon.svg",
    "/sw.js",
    "/atom.xml",
    "/rss.xml",
    "/feed.xml",
    "/index.xml",
];

const UNIVERSAL_ATOMINE_EXEMPT_PREFIXES: &[&str] = &[
    "/.well-known/",
    "/_edge/",
    "/__atomine_edge/",
    "/__atomine_gate/",
];

/// Static asset and edge-plumbing prefixes excluded from the built-in dynamic-exempt rate cap.
const EXEMPT_RATE_LIMIT_SKIP_PREFIXES: &[&str] = &[
    "/_edge/",
    "/__atomine_edge/",
    "/__atomine_gate/",
    "/assets/",
    "/wasm/",
    "/fonts/",
    "/images/",
    "/models/",
];

/// Fallback Elektrine platform paths used only if a platform origin in `ConfigBundle`
/// omits explicit `atomine_exempt_paths` / `atomine_exempt_prefixes`.
/// Customer origins (`type != "platform"`) never inherit this list.
const PLATFORM_FALLBACK_ATOMINE_EXEMPT_PATHS: &[&str] = &[
    "/health",
    "/health/monarch",
    "/health/monero",
    "/health/platform",
    "/canary/current.md",
    "/canary/current.md.asc",
    "/canary/current.md.mldsa65.sig",
    "/canary-key.asc",
    "/canary-key.mldsa65.pem",
    "/inbox",
    "/relay",
    "/jmap",
    "/dns-query",
    "/calendars",
    "/addressbooks",
    "/principals/users",
    "/mail/config-v1.1.xml",
    "/autoconfig/v1.1/config-v1.1.xml",
    "/autodiscover/autodiscover.xml",
    "/mail.mobileconfig",
    "/changelog.xml",
    "/changelog.json",
    "/finances.json",
    "/oauth/jwks",
    "/oauth/token",
    "/oauth/revoke",
    "/oauth/userinfo",
    "/oauth/indieauth/metadata",
    "/oauth/indieauth/auth",
    "/oauth/indieauth/token",
    "/login/oauth/access_token",
    "/login/oauth/userinfo",
];

const PLATFORM_FALLBACK_ATOMINE_EXEMPT_PREFIXES: &[&str] = &[
    "/_arblarg/",
    "/api/",
    "/atomine/",
    "/assets/",
    "/wasm/",
    "/fonts/",
    "/images/",
    "/models/",
    "/openapi/",
    "/uploads/",
    "/nodeinfo/",
    "/elektrined/",
    "/iwa/",
    "/canary/archive/",
    "/dav/",
    "/jmap/",
    "/dns-query/",
    "/calendars/",
    "/addressbooks/",
    "/principals/users/",
    "/soma-dav/",
    "/drive-dav/",
    "/users/",
    "/relay/",
    "/activities/",
    "/contexts/",
    "/tags/",
    "/media_proxy/",
    "/xrpc/",
    "/health/",
];


const ORIGIN_UNHEALTHY_THRESHOLD: u32 = 2;
const ORIGIN_COOLDOWN_SECS: u64 = 30;

#[derive(Debug, Default)]
pub struct OriginHealthTracker {
    state: Mutex<OriginHealthState>,
}

#[derive(Debug, Default)]
struct OriginHealthState {
    targets: HashMap<(String, usize), (u32, u64)>,
    rr_cursor: HashMap<String, usize>,
}

impl OriginHealthTracker {
    pub fn ordered_targets(
        &self,
        host: &str,
        lb_strategy: &str,
        total: usize,
        now_secs: u64,
    ) -> Vec<usize> {
        if total <= 1 {
            return vec![0];
        }
        let key_host = host.trim().to_ascii_lowercase();
        let Ok(mut guard) = self.state.lock() else {
            return (0..total).collect();
        };
        let start = if lb_strategy.eq_ignore_ascii_case("round_robin") {
            let slot = guard.rr_cursor.entry(key_host.clone()).or_insert(0);
            let cur = *slot % total;
            *slot = slot.wrapping_add(1);
            cur
        } else {
            0
        };
        let mut healthy = Vec::with_capacity(total);
        let mut cooling = Vec::new();
        for offset in 0..total {
            let idx = (start + offset) % total;
            let cooled = guard
                .targets
                .get(&(key_host.clone(), idx))
                .map(|&(_, until)| now_secs < until)
                .unwrap_or(false);
            if cooled {
                cooling.push(idx);
            } else {
                healthy.push(idx);
            }
        }
        healthy.extend(cooling);
        healthy
    }

    pub fn record_success(&self, host: &str, idx: usize) {
        let key_host = host.trim().to_ascii_lowercase();
        if let Ok(mut guard) = self.state.lock() {
            guard.targets.remove(&(key_host, idx));
        }
    }

    pub fn record_failure(&self, host: &str, idx: usize, now_secs: u64) {
        let key_host = host.trim().to_ascii_lowercase();
        if let Ok(mut guard) = self.state.lock() {
            if guard.targets.len() > 2048 {
                guard.targets.retain(|_, (_, until)| *until > now_secs);
            }
            let entry = guard.targets.entry((key_host, idx)).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            if entry.0 >= ORIGIN_UNHEALTHY_THRESHOLD {
                entry.1 = now_secs.saturating_add(ORIGIN_COOLDOWN_SECS);
            }
        }
    }
}

#[cfg(test)]
mod origin_health_tests {
    use super::OriginHealthTracker;

    #[test]
    fn round_robin_and_cooldown_skip_unhealthy_targets() {
        let tracker = OriginHealthTracker::default();
        assert_eq!(tracker.ordered_targets("example.com", "round_robin", 3, 100), vec![0, 1, 2]);
        assert_eq!(tracker.ordered_targets("example.com", "round_robin", 3, 100), vec![1, 2, 0]);
        assert_eq!(tracker.ordered_targets("example.com", "round_robin", 3, 100), vec![2, 0, 1]);

        tracker.record_failure("example.com", 0, 100);
        tracker.record_failure("example.com", 0, 101);
        assert_eq!(tracker.ordered_targets("example.com", "failover", 3, 105), vec![1, 2, 0]);
        // After cooldown expires, primary returns to front
        assert_eq!(tracker.ordered_targets("example.com", "failover", 3, 140), vec![0, 1, 2]);
        tracker.record_success("example.com", 0);
        assert_eq!(tracker.ordered_targets("example.com", "failover", 3, 141), vec![0, 1, 2]);
    }
}

#[derive(Clone)]
pub struct EdgeProxyState {
    pub identity: SharedRuntimeIdentity,
    pub origins: SharedOriginTable,
    pub metrics: Arc<EdgeMetrics>,
    pub default_ohttp_upstream: Option<String>,
    pub ohttp_gateway_url: String,
    pub control_plane_url: Option<String>,
    pub site_token: Option<Zeroizing<String>>,
    pub unfurl_rate_limit_per_min: u64,
    pub ohttp_rate_limit_per_min: u64,
    pub exempt_rate_limit_per_min: u64,
    pub atomine_gate: Arc<AtomineEdgeGate>,
    pub adaptive_gate: Option<Arc<AdaptiveAtomineGate>>,
    pub attested_rln: Arc<AttestedRlnVerifier>,
    pub masque: Arc<MasqueConfig>,
    pub atomine_gate_enabled: bool,
    pub extra_tls_domains: Vec<String>,
    pub allow_private_origins: bool,
    pub max_connections: usize,
    pub stream_idle_timeout: Duration,
    pub rate_limiter: Arc<EdgeRateLimiter>,
    pub cache: Arc<EdgeResponseCache>,
    pub cache_enabled: bool,
    pub h3_enabled: bool,
    pub threshold_tls_active: bool,
    pub threshold_tls_resolver: Option<Arc<DynamicThresholdP256CertResolver>>,
    pub verified_crawler_cidrs: Vec<IpCidr>,
    pub edge_intel: Arc<EdgeIntelTable>,
    pub origin_health: Arc<OriginHealthTracker>,
    pub source_hasher: Arc<EdgeSourceHasher>,
    pub conn_sources: Arc<ConnSourceMap>,
    pub pow_l4_gate: Arc<crate::pow_l4::PowBlindL4Gate>,
    pub pow_gate_only: bool,
    pub pir_store: Arc<crate::pir::EdgePirStore>,
    pub argon2_verify_semaphore: Arc<Semaphore>,
    pub pir_eval_semaphore: Arc<Semaphore>,
    pub unfurl_config: UnfurlConfig,
    tls_connector: TlsConnector,
    insecure_tls_connector: TlsConnector,
    upstream_pool: Arc<UpstreamConnPool>,
}


impl EdgeProxyState {
    pub fn new(
        identity: Arc<EdgeRuntimeIdentity>,
        origins: SharedOriginTable,
        metrics: Arc<EdgeMetrics>,
        default_ohttp_upstream: Option<String>,
    ) -> Self {
        Self::with_shared_identity(
            Arc::new(RwLock::new(identity)),
            origins,
            metrics,
            default_ohttp_upstream,
        )
    }

    pub fn with_shared_identity(
        identity: SharedRuntimeIdentity,
        origins: SharedOriginTable,
        metrics: Arc<EdgeMetrics>,
        default_ohttp_upstream: Option<String>,
    ) -> Self {
        let ohttp_gateway_url = default_ohttp_upstream
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|u| format!("{}/api/ohttp", u.trim().trim_end_matches('/')))
            .unwrap_or_else(|| "https://elektrine.com/api/ohttp".to_string());
        Self {
            identity,
            origins,
            metrics,
            default_ohttp_upstream,
            ohttp_gateway_url,
            control_plane_url: None,
            site_token: None,
            unfurl_rate_limit_per_min: DEFAULT_UNFURL_RATE_LIMIT_PER_MIN,
            ohttp_rate_limit_per_min: DEFAULT_OHTTP_RATE_LIMIT_PER_MIN,
            exempt_rate_limit_per_min: DEFAULT_EXEMPT_RATE_LIMIT_PER_MIN,
            atomine_gate: Arc::new(AtomineEdgeGate::generate(18)),
            adaptive_gate: None,
            attested_rln: Arc::new(AttestedRlnVerifier::new()),
            masque: Arc::new(MasqueConfig::from_env()),
            atomine_gate_enabled: true,
            extra_tls_domains: Vec::new(),
            allow_private_origins: false,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            stream_idle_timeout: DEFAULT_STREAM_IDLE_TIMEOUT,
            rate_limiter: Arc::new(EdgeRateLimiter::default()),
            cache: Arc::new(EdgeResponseCache::new(DEFAULT_CACHE_MAX_BYTES)),
            cache_enabled: true,
            h3_enabled: true,
            threshold_tls_active: false,
            threshold_tls_resolver: None,
            verified_crawler_cidrs: Vec::new(),
            edge_intel: Arc::new(EdgeIntelTable::from_env()),
            origin_health: Arc::new(OriginHealthTracker::default()),
            source_hasher: Arc::new(EdgeSourceHasher::generate(None)),
            conn_sources: Arc::new(ConnSourceMap::default()),
            pow_l4_gate: Arc::new(crate::pow_l4::PowBlindL4Gate::default()),
            pow_gate_only: false,
            pir_store: Arc::new(crate::pir::EdgePirStore::new()),
            argon2_verify_semaphore: Arc::new(Semaphore::new(
                std::thread::available_parallelism()
                    .map(|n| (n.get() * 2).clamp(8, 16))
                    .unwrap_or(8),
            )),
            pir_eval_semaphore: Arc::new(Semaphore::new(
                std::thread::available_parallelism()
                    .map(|n| n.get().clamp(2, 8))
                    .unwrap_or(4),
            )),
            unfurl_config: UnfurlConfig::default(),
            tls_connector: build_tls_connector(),
            insecure_tls_connector: build_insecure_tls_connector(),
            upstream_pool: Arc::new(UpstreamConnPool::default()),
        }
    }

    pub fn with_ohttp_gateway_url(mut self, url: Option<String>) -> Self {
        if let Some(u) = url.filter(|s| !s.trim().is_empty()) {
            self.ohttp_gateway_url = u.trim().to_string();
        }
        self
    }

    pub fn with_exempt_rate_limit_per_min(mut self, limit: u64) -> Self {
        self.exempt_rate_limit_per_min = limit;
        self
    }

    pub fn with_h3_enabled(mut self, enabled: bool) -> Self {
        self.h3_enabled = enabled;
        self
    }

    pub fn with_threshold_tls_active(mut self, active: bool) -> Self {
        self.threshold_tls_active = active;
        self
    }

    pub fn with_threshold_tls_resolver(
        mut self,
        resolver: Option<Arc<DynamicThresholdP256CertResolver>>,
    ) -> Self {
        self.threshold_tls_resolver = resolver;
        self
    }

    pub fn with_pow_l4_gate(mut self, gate: Arc<crate::pow_l4::PowBlindL4Gate>) -> Self {
        self.pow_l4_gate = gate;
        self
    }

    pub fn with_pow_gate_only(mut self, gate_only: bool) -> Self {
        self.pow_gate_only = gate_only;
        self
    }

    /// Returns `false` when HTTP/3 is disabled globally, when serving the
    /// `pow_blind_l4` PoW gate, OR when `host` is served by Monarch Threshold TLS
    /// (platform or customer), so browsers stay on TCP :443 until handed off.
    pub fn is_h3_allowed_for_host(&self, host: &str) -> bool {
        if !self.h3_enabled || self.pow_gate_only {
            return false;
        }
        if let Ok(t) = self.origins.read()
            && let Some(origin) = t.lookup(host)
            && origin.mode == "pow_blind_l4"
        {
            return false;
        }
        if let Some(ref resolver) = self.threshold_tls_resolver
            && resolver.matches_sni(host)
        {
            return false;
        }
        true
    }

    pub fn with_verified_crawler_cidrs(mut self, cidrs: Vec<IpCidr>) -> Self {
        self.verified_crawler_cidrs = cidrs;
        self
    }

    pub fn with_source_tracking(
        mut self,
        source_hasher: Arc<EdgeSourceHasher>,
        conn_sources: Arc<ConnSourceMap>,
    ) -> Self {
        self.source_hasher = source_hasher;
        self.conn_sources = conn_sources;
        self
    }

    pub fn current_identity(&self) -> Arc<EdgeRuntimeIdentity> {
        self.identity
            .read()
            .expect("identity lock poisoned")
            .clone()
    }

    pub fn with_atomine_gate(mut self, enabled: bool, gate: Arc<AtomineEdgeGate>) -> Self {
        self.atomine_gate_enabled = enabled;
        self.atomine_gate = gate;
        self
    }

    pub fn with_adaptive_gate(mut self, adaptive: Option<Arc<AdaptiveAtomineGate>>) -> Self {
        self.adaptive_gate = adaptive;
        self
    }

    pub fn with_control_plane_url(mut self, url: Option<String>) -> Self {
        self.control_plane_url = url.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_site_token(mut self, token: Option<Zeroizing<String>>) -> Self {
        self.site_token = token.filter(|t| !t.trim().is_empty());
        self
    }

    pub fn with_endpoint_rate_limits(mut self, unfurl_per_min: u64, ohttp_per_min: u64) -> Self {
        self.unfurl_rate_limit_per_min = unfurl_per_min.max(1);
        self.ohttp_rate_limit_per_min = ohttp_per_min.max(1);
        self
    }

    pub fn with_extra_tls_domains(mut self, domains: Vec<String>) -> Self {
        self.extra_tls_domains = domains
            .into_iter()
            .map(|d| ssrf::normalize_host(&d))
            .filter(|d| !d.is_empty())
            .collect();
        self
    }

    pub fn with_limits(mut self, max_connections: usize, stream_idle_timeout: Duration) -> Self {
        self.max_connections = max_connections.max(1);
        self.stream_idle_timeout = stream_idle_timeout.max(Duration::from_millis(50));
        self
    }

    pub fn with_cache(mut self, enabled: bool, max_total_bytes: usize) -> Self {
        self.cache_enabled = enabled;
        self.cache = Arc::new(EdgeResponseCache::new(max_total_bytes));
        self
    }

    pub fn with_allow_private_origins_for_test(mut self, allow: bool) -> Self {
        self.allow_private_origins = allow;
        self
    }

    pub fn with_unfurl_config(mut self, config: UnfurlConfig) -> Self {
        self.unfurl_config = config;
        self
    }
}

pub async fn copy_with_idle_timeout<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = timeout(idle_timeout, reader.read(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stream read idle timeout"))??;
        if n == 0 {
            return Ok(total);
        }
        timeout(idle_timeout, writer.write_all(&buf[..n]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stream write idle timeout"))??;
        // Flush after writing so TLS wrappers (tokio-rustls) that accepted plaintext
        // into their internal send buffer during a transient WouldBlock never leave
        // the tail of a large WebSocket frame (e.g. a 400 KB LiveView phx_join reply)
        // stranded until the next upstream message arrives.
        timeout(idle_timeout, writer.flush())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stream flush idle timeout"))??;
        total = total.saturating_add(n as u64);
    }
}

pub async fn copy_bidirectional_with_idle_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let client_to_upstream = async {
        let n = copy_with_idle_timeout(&mut ar, &mut bw, idle_timeout).await?;
        let _ = bw.shutdown().await;
        Ok::<u64, io::Error>(n)
    };
    let upstream_to_client = async {
        let n = copy_with_idle_timeout(&mut br, &mut aw, idle_timeout).await?;
        let _ = aw.shutdown().await;
        Ok::<u64, io::Error>(n)
    };

    tokio::try_join!(client_to_upstream, upstream_to_client)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcceptErrorAction {
    RetryImmediate,
    RetryWithBackoff,
    Fatal,
}

pub(crate) fn classify_accept_error(err: &std::io::Error) -> AcceptErrorAction {
    match err.kind() {
        std::io::ErrorKind::ConnectionRefused
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::Interrupted
        | std::io::ErrorKind::WouldBlock => return AcceptErrorAction::RetryImmediate,
        std::io::ErrorKind::OutOfMemory => return AcceptErrorAction::RetryWithBackoff,
        _ => {}
    }

    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        match code {
            libc::ECONNABORTED
            | libc::ECONNRESET
            | libc::ECONNREFUSED
            | libc::EINTR
            | libc::EWOULDBLOCK
            | libc::EPROTO
            | libc::EPERM => return AcceptErrorAction::RetryImmediate,
            libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM => {
                return AcceptErrorAction::RetryWithBackoff;
            }
            _ => {}
        }
    }

    AcceptErrorAction::Fatal
}

pub(crate) async fn accept_next(
    listener: &TcpListener,
    label: &str,
) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
    loop {
        match listener.accept().await {
            Ok(pair) => return Ok(pair),
            Err(err) => match classify_accept_error(&err) {
                AcceptErrorAction::RetryImmediate => continue,
                AcceptErrorAction::RetryWithBackoff => {
                    eprintln!("[elektrine-edge] {label} accept resource pressure: {err}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                AcceptErrorAction::Fatal => return Err(err),
            },
        }
    }
}

pub async fn serve(listener: TcpListener, state: EdgeProxyState) -> std::io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(state.max_connections.max(1)));
    loop {
        let (mut stream, peer_addr) = accept_next(&listener, "http proxy").await?;
        let _ = stream.set_nodelay(true);
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            let _ = timeout(
                Duration::from_secs(1),
                write_http_response(&mut stream, 503, "text/plain", b"Service Unavailable\n"),
            )
            .await;
            continue;
        };
        let state_cloned = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_stream(stream, peer_addr.ip(), state_cloned).await;
        });
    }
}


struct ParsedHttpHead {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

const MAX_KEEPALIVE_REQUESTS: usize = 200;
const KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

fn client_wants_keep_alive(headers: &[(String, String)]) -> bool {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection")
            && v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        {
            return false;
        }
    }
    true
}

#[allow(clippy::result_unit_err)]
pub async fn handle_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer_ip: IpAddr,
    state: EdgeProxyState,
) -> Result<(), ()> {
    let res = match read_http_head(&mut stream, MAX_CLIENT_HTTP_HEAD_BYTES, CLIENT_HEAD_TIMEOUT)
        .await
    {
        Ok((head, leftover)) => {
            handle_single_request(&mut stream, peer_ip, &state, &head, leftover, false, None)
                .await
                .map(|_| ())
        }
        Err(()) => Err(()),
    };
    let _ = stream.shutdown().await;
    res
}

/// Persistent HTTP/1.1 keep-alive handler for direct TLS 1.3 clients (e.g.
/// Monarch Threshold-TLS on port 443), avoiding a new TLS handshake per asset.
#[allow(clippy::result_unit_err)]
pub async fn handle_stream_keepalive<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    peer_ip: IpAddr,
    state: EdgeProxyState,
) -> Result<(), ()> {
    handle_stream_keepalive_with_sni(stream, peer_ip, state, None).await
}

/// Persistent HTTP/1.1 keep-alive handler that binds every request's HTTP `Host`
/// header to `negotiated_sni` (when present) and fails closed with HTTP `421
/// Misdirected Request` on any cross-tenant SNI/Host mismatch (MED-14).
#[allow(clippy::result_unit_err)]
pub async fn handle_stream_keepalive_with_sni<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer_ip: IpAddr,
    state: EdgeProxyState,
    negotiated_sni: Option<String>,
) -> Result<(), ()> {
    let mut res = Ok(());
    for req_idx in 0..MAX_KEEPALIVE_REQUESTS {
        let head_timeout = if req_idx == 0 {
            CLIENT_HEAD_TIMEOUT
        } else {
            KEEPALIVE_IDLE_TIMEOUT
        };
        let (head, leftover) =
            match read_http_head(&mut stream, MAX_CLIENT_HTTP_HEAD_BYTES, head_timeout).await {
                Ok(pair) => pair,
                Err(()) => {
                    // Clean client EOF / idle timeout after serving >= 1 request is normal.
                    if req_idx == 0 {
                        res = Err(());
                    }
                    break;
                }
            };
        let allow_ka =
            req_idx + 1 < MAX_KEEPALIVE_REQUESTS && client_wants_keep_alive(&head.headers);
        match handle_single_request(
            &mut stream,
            peer_ip,
            &state,
            &head,
            leftover,
            allow_ka,
            negotiated_sni.as_deref(),
        )
        .await
        {
            Ok(true) => continue,
            Ok(false) => break,
            Err(()) => {
                res = Err(());
                break;
            }
        }
    }
    let _ = stream.shutdown().await;
    res
}

fn host_matches_negotiated_sni(headers: &[(String, String)], negotiated_sni: &str) -> bool {
    let sni_norm = crate::config_sync::normalize_host_header(negotiated_sni);
    if sni_norm.is_empty() {
        return false;
    }
    let mut host_iter = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str());
    let Some(first_host) = host_iter.next() else {
        return false;
    };
    if host_iter.next().is_some() {
        // Multiple Host headers are forbidden on SNI-bound TLS connections.
        return false;
    }
    let host_norm = crate::config_sync::normalize_host_header(first_host);
    !host_norm.is_empty() && host_norm == sni_norm
}

async fn handle_single_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
    allow_keep_alive: bool,
    negotiated_sni: Option<&str>,
) -> Result<bool, ()> {
    if let Some(sni) = negotiated_sni
        && !host_matches_negotiated_sni(&head.headers, sni)
    {
        state.metrics.record_response(421, 20);
        return write_http_response(stream, 421, "text/plain", b"Misdirected Request\n")
            .await
            .map(|_| false);
    }
    let bare_path = head.path.split('?').next().unwrap_or(head.path.as_str());

    match (head.method.as_str(), bare_path) {
        ("GET", "/status") => {
            let identity = state.current_identity();
            let uki_mount_status = elektrine_core::runtime_invariants::read_uki_mount_status();
            let body = serde_json::json!({
                "ok": true,
                "site_name": identity.site_name,
                "ram_only": identity.ram_only,
                "sev_snp_report_present": identity.sev_snp_report_b64.is_some(),
                "ech_present": !state.threshold_tls_active && identity.ech_config_list_b64.is_some(),
                "uki_mount_status": uki_mount_status,
                "metrics": state.metrics.snapshot(),
            });
            let bytes = serde_json::to_vec(&body).unwrap_or_default();
            state.metrics.record_response(200, bytes.len());
            write_http_response(stream, 200, "application/json", &bytes)
                .await
                .map(|_| false)
        }
        ("GET", "/.well-known/ohttp-gateway") => {
            let identity = state.current_identity();
            let bytes = identity.ohttp_key_config_list.clone();
            state.metrics.record_response(200, bytes.len());
            write_ohttp_cors_response(
                stream,
                200,
                "application/ohttp-keys",
                &bytes,
                "GET, OPTIONS",
            )
            .await
            .map(|_| false)
        }
        ("OPTIONS", "/.well-known/ohttp-gateway") => {
            state.metrics.record_response(204, 0);
            write_ohttp_preflight_response(stream, "GET, OPTIONS")
                .await
                .map(|_| false)
        }
        ("POST" | "CONNECT", p) if p.starts_with("/.well-known/masque/udp/") => {
            handle_masque_udp(stream, state, head, leftover)
                .await
                .map(|_| false)
        }
        ("GET", "/_edge/tls/allow") => {
            handle_tls_allow(stream, peer_ip, state, head, negotiated_sni)
                .await
                .map(|_| false)
        }
        ("POST", "/_edge/unfurl") => handle_direct_unfurl_connection(
            stream,
            peer_ip,
            state,
            head,
            leftover,
            negotiated_sni,
        )
        .await
        .map(|_| false),
        ("OPTIONS", "/_edge/pir/query") => {
            state.metrics.record_response(204, 0);
            write_ohttp_preflight_response(stream, "POST, OPTIONS")
                .await
                .map(|_| false)
        }
        ("GET", "/_edge/pir/meta") => {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "version": "elektrine-dpf-pir-v1",
                "tables": state.pir_store.metadata_json(),
            }))
            .unwrap_or_default();
            state.metrics.record_response(200, bytes.len());
            write_ohttp_cors_response(stream, 200, "application/json", &bytes, "GET, OPTIONS")
                .await
                .map(|_| false)
        }
        ("POST", "/_edge/pir/query") => {
            handle_pir_query_connection(stream, peer_ip, state, head, leftover)
                .await
                .map(|_| false)
        }
        ("POST", "/_edge/pir/sync") => handle_pir_sync_connection(
            stream,
            peer_ip,
            state,
            head,
            leftover,
            negotiated_sni,
        )
        .await
        .map(|_| false),
        ("OPTIONS", "/ohttp/relay") => {
            state.metrics.record_response(204, 0);
            write_ohttp_preflight_response(stream, "POST, OPTIONS")
                .await
                .map(|_| false)
        }
        ("POST", "/ohttp/relay") => {
            handle_ohttp_relay_connection(stream, peer_ip, state, head, leftover)
                .await
                .map(|_| false)
        }
        (_, "/ohttp/relay") => {
            let body =
                b"Elektrine Blind OHTTP Relay (RFC 9458): POST message/ohttp-req to this endpoint.\n";
            state.metrics.record_response(405, body.len());
            write_ohttp_cors_response(
                stream,
                405,
                "text/plain",
                if head.method == "HEAD" { b"" } else { body },
                "POST, OPTIONS",
            )
            .await
            .map(|_| false)
        }
        ("OPTIONS", "/ohttp") => {
            state.metrics.record_response(204, 0);
            write_ohttp_preflight_response(stream, "POST, OPTIONS")
                .await
                .map(|_| false)
        }
        ("POST", "/ohttp") => {
            let body = read_bounded_body(stream, &head.headers, leftover, MAX_OHTTP_BODY_BYTES)
                .await?;
            let (source_token, _) = resolve_source_token(peer_ip, &head.headers, state);
            let (status, content_type, resp_body) = handle_ohttp_request_with_sni(
                state,
                peer_ip,
                &head.headers,
                &source_token,
                &body,
                negotiated_sni,
            )
            .await;
            write_ohttp_cors_response(
                stream,
                status,
                content_type,
                &resp_body,
                "POST, OPTIONS",
            )
            .await
            .map(|_| false)
        }
        (_, "/ohttp") => {
            let body =
                b"Elektrine OHTTP Gateway (RFC 9458): POST message/ohttp-req to this endpoint.\n";
            state.metrics.record_response(405, body.len());
            write_ohttp_cors_response(
                stream,
                405,
                "text/plain",
                if head.method == "HEAD" { b"" } else { body },
                "POST, OPTIONS",
            )
            .await
            .map(|_| false)
        }
        ("GET" | "HEAD", p) if embedded_asset(p).is_some() => {
            if let Some((content_type, bytes)) = embedded_asset(p) {
                state.metrics.record_response(200, bytes.len());
                let keep = allow_keep_alive && leftover.is_empty();
                let conn_hdr = if keep {
                    "Connection: keep-alive\r\nKeep-Alive: timeout=30, max=200"
                } else {
                    "Connection: close"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nCache-Control: public, max-age=31536000, immutable\r\nAccess-Control-Allow-Origin: *\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n{conn_hdr}\r\n\r\n",
                    bytes.len()
                );
                stream.write_all(resp.as_bytes()).await.map_err(|_| ())?;
                if head.method != "HEAD" {
                    stream.write_all(bytes).await.map_err(|_| ())?;
                }
                stream.flush().await.map_err(|_| ())?;
                Ok(keep)
            } else {
                Ok(false)
            }
        }
        ("POST", p) if p == ATOMINE_VERIFY_PATH => {
            let body =
                read_bounded_body(stream, &head.headers, leftover, MAX_FORM_BODY_BYTES).await?;
            handle_atomine_verify(stream, peer_ip, state, head, &body)
                .await
                .map(|_| false)
        }
        _ => proxy_http_stream(stream, peer_ip, state, head, leftover, allow_keep_alive).await,
    }
}

async fn handle_masque_udp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
) -> Result<(), ()> {
    let auth = first_header(&head.headers, "proxy-authorization")
        .or_else(|| first_header(&head.headers, "authorization"));
    if !state.masque.is_authorized(auth) {
        state.metrics.record_response(407, 29);
        return write_http_response(
            stream,
            407,
            "text/plain",
            b"MASQUE Proxy Auth Required\n",
        )
        .await;
    }
    let Some(target) = parse_masque_udp_path(&head.path) else {
        state.metrics.record_response(400, 21);
        return write_http_response(stream, 400, "text/plain", b"Invalid MASQUE path\n").await;
    };
    if !state.masque.is_target_allowed(target) {
        state.metrics.record_response(403, 25);
        return write_http_response(stream, 403, "text/plain", b"MASQUE target forbidden\n").await;
    }

    let ok_hdr = "HTTP/1.1 200 OK\r\nCapsule-Protocol: ?1\r\nCache-Control: no-store\r\n\r\n";
    stream.write_all(ok_hdr.as_bytes()).await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())?;
    state.metrics.record_response(200, 0);

    // Prepend any buffered capsule bytes before bridging to the live UDP target.
    let prefixed = PrefixedStream {
        prefix: leftover,
        pos: 0,
        inner: stream,
    };
    let _ = bridge_capsule_udp_stream(prefixed, target, state.stream_idle_timeout).await;
    Ok(())
}

struct PrefixedStream<'a, S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: &'a mut S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

fn is_proxied_external_request(headers: &[(String, String)]) -> bool {
    first_header(headers, EDGE_LOCAL_PORT_HEADER).is_some()
        || first_header(headers, "x-forwarded-proto").is_some()
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn has_valid_site_bearer_token(
    headers: &[(String, String)],
    expected: Option<&Zeroizing<String>>,
) -> bool {
    let Some(secret) = expected else {
        return false;
    };
    let Some(auth) = first_header(headers, "authorization") else {
        return false;
    };
    let trimmed = auth.trim();
    let provided = if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        trimmed[7..].trim()
    } else {
        return false;
    };
    !provided.is_empty() && constant_time_eq_bytes(provided.as_bytes(), secret.as_bytes())
}

fn is_tls_allow_permitted(peer_ip: IpAddr, headers: &[(String, String)]) -> bool {
    peer_ip.is_loopback() && !is_proxied_external_request(headers)
}

async fn handle_tls_allow<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    negotiated_sni: Option<&str>,
) -> Result<(), ()> {
    if negotiated_sni.is_some() || !is_tls_allow_permitted(peer_ip, &head.headers) {
        state.metrics.record_response(403, 9);
        return write_http_response(stream, 403, "text/plain", b"forbidden").await;
    }

    let raw_domain = extract_query_param(&head.path, "domain").unwrap_or_default();
    let domain = ssrf::normalize_host(&raw_domain);
    // HIGH-10: Never approve Caddy on-demand single-node TLS issuance for any
    // Threshold-TLS SNI or blind_l4 passthrough origin (even if listed in extra_tls_domains).
    let blocked_for_caddy = domain.is_empty()
        || state
            .threshold_tls_resolver
            .as_ref()
            .is_some_and(|resolver| resolver.matches_sni(&domain))
        || state
            .origins
            .read()
            .ok()
            .is_some_and(|table| table.is_blind_l4_host(&domain));
    let allowed = !blocked_for_caddy
        && (state.extra_tls_domains.iter().any(|d| d == &domain)
            || state
                .origins
                .read()
                .ok()
                .is_some_and(|table| table.allows_l7_tls(&domain)));

    if allowed {
        state.metrics.record_response(200, 7);
        write_http_response(stream, 200, "text/plain", b"allowed").await
    } else {
        state.metrics.record_response(403, 9);
        write_http_response(stream, 403, "text/plain", b"forbidden").await
    }
}

async fn handle_direct_unfurl_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
    negotiated_sni: Option<&str>,
) -> Result<(), ()> {
    let proxied_external = negotiated_sni.is_some() || is_proxied_external_request(&head.headers);
    let direct_loopback = peer_ip.is_loopback() && !proxied_external;
    let token_authed = has_valid_site_bearer_token(&head.headers, state.site_token.as_ref());
    if negotiated_sni.is_some() || (!direct_loopback && !token_authed) {
        let err = br#"{"error":"unfurl_forbidden"}"#;
        state.metrics.record_response(403, err.len());
        return write_http_response(stream, 403, "application/json", err).await;
    }

    let (source_token, _) = resolve_source_token(peer_ip, &head.headers, state);
    let now = AtomineEdgeGate::unix_now();
    if !state.rate_limiter.check_and_increment(
        RL_RULE_UNFURL,
        "_edge/unfurl",
        &source_token,
        now,
        60,
        state.unfurl_rate_limit_per_min,
    ) {
        let err = br#"{"error":"rate_limited"}"#;
        state.metrics.record_response(429, err.len());
        let resp = format!(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            err.len()
        );
        stream.write_all(resp.as_bytes()).await.map_err(|_| ())?;
        stream.write_all(err).await.map_err(|_| ())?;
        return stream.flush().await.map_err(|_| ());
    }

    let body = read_bounded_body(stream, &head.headers, leftover, MAX_UNFURL_REQ_BYTES).await?;
    let (status, content_type, resp_body) = handle_unfurl_request(state, &body).await;
    write_http_response(stream, status, content_type, &resp_body).await
}

async fn handle_pir_query_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
) -> Result<(), ()> {
    let (source_token, _) = resolve_source_token(peer_ip, &head.headers, state);
    let now = AtomineEdgeGate::unix_now();
    if !state.rate_limiter.check_and_increment(
        RL_RULE_PIR_QUERY,
        "_edge/pir/query",
        &source_token,
        now,
        60,
        DEFAULT_PIR_QUERY_RATE_LIMIT_PER_MIN,
    ) {
        let err = br#"{"error":"rate_limited"}"#;
        state.metrics.record_response(429, err.len());
        return write_ohttp_cors_response(stream, 429, "application/json", err, "POST, OPTIONS")
            .await;
    }

    const MAX_PIR_QUERY_BODY: usize = 8 * 1024;
    let body = match read_bounded_body(stream, &head.headers, leftover, MAX_PIR_QUERY_BODY).await {
        Ok(b) => b,
        Err(_) => {
            let err = br#"{"error":"pir_query_too_large"}"#;
            state.metrics.record_response(413, err.len());
            return write_ohttp_cors_response(stream, 413, "application/json", err, "POST, OPTIONS")
                .await;
        }
    };
    let parsed: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            let err = br#"{"error":"invalid_pir_json"}"#;
            state.metrics.record_response(400, err.len());
            return write_ohttp_cors_response(stream, 400, "application/json", err, "POST, OPTIONS")
                .await;
        }
    };
    let table = parsed.get("table").and_then(|v| v.as_str()).unwrap_or("");
    let key_b64 = parsed.get("key_b64").and_then(|v| v.as_str()).unwrap_or("");
    let requested_epoch = parsed
        .get("epoch")
        .and_then(|v| v.as_u64())
        .or_else(|| extract_query_param(&head.path, "epoch").and_then(|s| s.parse::<u64>().ok()));

    // H-17 / M-15: Clone `Arc<PirTable>` under a brief read lock, releasing the
    // `RwLock` immediately before offloading CPU-heavy DPF evaluation onto a
    // semaphore-bounded blocking worker thread.
    let table_arc = match state.pir_store.get_table(table, requested_epoch) {
        Ok(t) => t,
        Err((code, msg)) => {
            let resp = serde_json::to_vec(&serde_json::json!({ "error": msg })).unwrap_or_default();
            state.metrics.record_response(code, resp.len());
            return write_ohttp_cors_response(stream, code, "application/json", &resp, "POST, OPTIONS")
                .await;
        }
    };
    let permit = match timeout(
        Duration::from_millis(50),
        state.pir_eval_semaphore.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => {
            let err = br#"{"error":"pir_busy"}"#;
            state.metrics.record_response(503, err.len());
            return write_ohttp_cors_response(stream, 503, "application/json", err, "POST, OPTIONS")
                .await;
        }
    };
    let key_b64_owned = key_b64.to_string();
    let eval_res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        crate::pir::EdgePirStore::eval_table_b64(&table_arc, &key_b64_owned)
    })
    .await;

    match eval_res {
        Ok(Ok((epoch, share_b64))) => {
            let resp = serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "table": table,
                "epoch": epoch,
                "share_b64": share_b64,
            }))
            .unwrap_or_default();
            state.metrics.record_response(200, resp.len());
            write_ohttp_cors_response(stream, 200, "application/json", &resp, "POST, OPTIONS").await
        }
        Ok(Err((code, msg))) => {
            let resp = serde_json::to_vec(&serde_json::json!({ "error": msg })).unwrap_or_default();
            state.metrics.record_response(code, resp.len());
            write_ohttp_cors_response(stream, code, "application/json", &resp, "POST, OPTIONS")
                .await
        }
        Err(_) => {
            let err = br#"{"error":"pir_eval_failed"}"#;
            state.metrics.record_response(500, err.len());
            write_ohttp_cors_response(stream, 500, "application/json", err, "POST, OPTIONS").await
        }
    }
}

async fn handle_pir_sync_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
    negotiated_sni: Option<&str>,
) -> Result<(), ()> {
    let proxied_external = negotiated_sni.is_some() || is_proxied_external_request(&head.headers);
    let loopback_unconfigured =
        state.site_token.is_none() && peer_ip.is_loopback() && !proxied_external;
    let token_authed = has_valid_site_bearer_token(&head.headers, state.site_token.as_ref());
    if negotiated_sni.is_some() || (!loopback_unconfigured && !token_authed) {
        let err = br#"{"error":"pir_sync_forbidden"}"#;
        state.metrics.record_response(403, err.len());
        return write_http_response(stream, 403, "application/json", err).await;
    }
    const MAX_PIR_SYNC_BODY: usize = 16 * 1024 * 1024;
    let body = read_bounded_body(stream, &head.headers, leftover, MAX_PIR_SYNC_BODY).await?;
    let parsed: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            let err = br#"{"error":"invalid_pir_sync_json"}"#;
            state.metrics.record_response(400, err.len());
            return write_http_response(stream, 400, "application/json", err).await;
        }
    };
    let table = parsed.get("table").and_then(|v| v.as_str()).unwrap_or("");
    let epoch = parsed.get("epoch").and_then(|v| v.as_u64()).unwrap_or(0);
    let domain_bits = parsed
        .get("domain_bits")
        .and_then(|v| v.as_u64())
        .and_then(|v| u8::try_from(v).ok())
        .unwrap_or(0);
    let record_len = parsed
        .get("record_len")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or(0);
    let flat_b64 = parsed.get("flat_b64").and_then(|v| v.as_str()).unwrap_or("");
    let flat_bytes = match data_encoding::BASE64.decode(flat_b64.trim().as_bytes()) {
        Ok(b) => b,
        Err(_) => {
            let err = br#"{"error":"invalid_flat_b64"}"#;
            state.metrics.record_response(400, err.len());
            return write_http_response(stream, 400, "application/json", err).await;
        }
    };

    match state
        .pir_store
        .load_table(table, epoch, domain_bits, record_len, flat_bytes)
    {
        Ok(()) => {
            let resp = br#"{"ok":true}"#;
            state.metrics.record_response(200, resp.len());
            write_http_response(stream, 200, "application/json", resp).await
        }
        Err(msg) => {
            let resp = serde_json::to_vec(&serde_json::json!({ "error": msg })).unwrap_or_default();
            state.metrics.record_response(400, resp.len());
            write_http_response(stream, 400, "application/json", &resp).await
        }
    }
}

async fn verify_pow_work_bounded(
    state: &EdgeProxyState,
    challenge: String,
    solution: String,
    algo: PowAlgorithm,
    difficulty: u8,
) -> Result<bool, u16> {
    match algo {
        PowAlgorithm::Sha256 => Ok(AtomineEdgeGate::verify_pow_work(
            &challenge, &solution, algo, difficulty,
        )),
        PowAlgorithm::Argon2id => {
            let permit = match timeout(
                Duration::from_millis(25),
                state.argon2_verify_semaphore.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(p)) => p,
                _ => return Err(503),
            };
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                AtomineEdgeGate::verify_pow_work(&challenge, &solution, algo, difficulty)
            })
            .await
            .map_err(|_| 500u16)
        }
    }
}

async fn handle_atomine_verify<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    body: &[u8],
) -> Result<(), ()> {
    let raw_host = first_header(&head.headers, "host").unwrap_or("");
    let norm_host = ssrf::normalize_host(raw_host.split(':').next().unwrap_or(""));
    // H-6 / H-24: Reject unknown/unconfigured hosts BEFORE running rate limits,
    // Argon2id, or recording per-host metrics.
    let Some(matched_origin) = state
        .origins
        .read()
        .ok()
        .and_then(|t| t.lookup(&norm_host).cloned())
    else {
        state.metrics.record_response(404, 13);
        return write_http_response(stream, 404, "text/plain", b"Unknown host\n").await;
    };
    let metric_host = matched_origin.host.as_str();
    let ua = first_header(&head.headers, "user-agent").unwrap_or("");
    let (source_token, _per_visitor, _peer_intel, effective_peer_ip) =
        resolve_source_and_peer_info(peer_ip, &head.headers, state);
    let client_bind = atomine_client_binding(peer_ip, effective_peer_ip, &source_token);
    let now = AtomineEdgeGate::unix_now();

    // H-6: Key verify rate-limits BOTH globally per visitor AND per canonical origin
    // so attackers cannot multiply Argon2id verification rate by rotating Host headers.
    let allowed_global = state.rate_limiter.check_and_increment(
        RL_RULE_ATOMINE_VERIFY_GLOBAL,
        "__atomine_verify__",
        &source_token,
        now,
        60,
        DEFAULT_ATOMINE_VERIFY_RATE_LIMIT_PER_MIN,
    );
    let allowed_origin = allowed_global
        && state.rate_limiter.check_and_increment(
            RL_RULE_ATOMINE_VERIFY,
            metric_host,
            &source_token,
            now,
            60,
            DEFAULT_ATOMINE_VERIFY_RATE_LIMIT_PER_MIN,
        );
    if !allowed_origin {
        state.metrics.record_host_mitigation(metric_host, "rate_limit");
        let body = b"<h1>Too Many Requests</h1><p>Please wait and try again.</p>";
        state
            .metrics
            .record_host_response(metric_host, 429, body.len());
        let resp = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/html; charset=utf-8\r\nRetry-After: 5\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await.map_err(|_| ())?;
        stream.write_all(body).await.map_err(|_| ())?;
        return stream.flush().await.map_err(|_| ());
    }
    let form = parse_form_urlencoded(body);
    let challenge = form.get("challenge").map(String::as_str).unwrap_or("");
    let solution = form.get("solution").map(String::as_str).unwrap_or("");
    let captcha_token = form.get("captcha_token").map(String::as_str).unwrap_or("");
    let captcha_answer = form.get("captcha_answer").map(String::as_str).unwrap_or("");
    let return_to = safe_return_to(form.get("return_to").map(String::as_str).unwrap_or("/"));

    let shared_secret = state
        .origins
        .read()
        .ok()
        .and_then(|t| t.atomine_secret().copied());

    let verify_outcome: Result<Option<(SolvedGateMode, u8)>, u16> = if !captcha_token.is_empty() {
        match state.atomine_gate.verify_captcha_bound(
            &norm_host,
            ua,
            &client_bind,
            captcha_token,
            captcha_answer,
            now,
            shared_secret.as_ref(),
        ) {
            Some(cap) if state.atomine_gate.is_challenge_spent(&cap.token_id, now) => Ok(None),
            Some(cap) if !cap.require_pow => {
                if state
                    .atomine_gate
                    .mark_challenge_spent(&cap.token_id, cap.exp, now)
                {
                    Ok(Some((SolvedGateMode::Captcha, 0)))
                } else {
                    Ok(None)
                }
            }
            Some(cap) => {
                if let Some(pow_pre) = state.atomine_gate.verify_solution_preflight_bound(
                    &norm_host,
                    ua,
                    &client_bind,
                    challenge,
                    solution,
                    now,
                    shared_secret.as_ref(),
                ) {
                    if state.atomine_gate.is_challenge_spent(&pow_pre.token_id, now) {
                        Ok(None)
                    } else {
                        match verify_pow_work_bounded(
                            state,
                            pow_pre.challenge,
                            solution.trim().to_string(),
                            pow_pre.algo,
                            pow_pre.difficulty,
                        )
                        .await
                        {
                            Ok(true) => {
                                let cap_fresh = state
                                    .atomine_gate
                                    .mark_challenge_spent(&cap.token_id, cap.exp, now);
                                let pow_fresh = state
                                    .atomine_gate
                                    .mark_challenge_spent(&pow_pre.token_id, pow_pre.exp, now);
                                if cap_fresh && pow_fresh {
                                    Ok(Some((SolvedGateMode::Both, pow_pre.difficulty)))
                                } else {
                                    Ok(None)
                                }
                            }
                            Ok(false) => Ok(None),
                            Err(code) => Err(code),
                        }
                    }
                } else {
                    Ok(None)
                }
            }
            None => Ok(None),
        }
    } else if let Some(pow_pre) = state.atomine_gate.verify_solution_preflight_bound(
        &norm_host,
        ua,
        &client_bind,
        challenge,
        solution,
        now,
        shared_secret.as_ref(),
    ) {
        if state.atomine_gate.is_challenge_spent(&pow_pre.token_id, now) {
            Ok(None)
        } else {
            match verify_pow_work_bounded(
                state,
                pow_pre.challenge,
                solution.trim().to_string(),
                pow_pre.algo,
                pow_pre.difficulty,
            )
            .await
            {
                Ok(true) => {
                    if state
                        .atomine_gate
                        .mark_challenge_spent(&pow_pre.token_id, pow_pre.exp, now)
                    {
                        Ok(Some((SolvedGateMode::Pow, pow_pre.difficulty)))
                    } else {
                        Ok(None)
                    }
                }
                Ok(false) => Ok(None),
                Err(code) => Err(code),
            }
        }
    } else {
        Ok(None)
    };

    match verify_outcome {
        Err(503) => {
            state.metrics.record_host_mitigation(metric_host, "rate_limit");
            let body = b"<h1>Verification Busy</h1><p>Please retry in a moment.</p>";
            state
                .metrics
                .record_host_response(metric_host, 503, body.len());
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html; charset=utf-8\r\nRetry-After: 2\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.map_err(|_| ())?;
            stream.write_all(body).await.map_err(|_| ())?;
            stream.flush().await.map_err(|_| ())
        }
        Err(_) => {
            state.metrics.record_host_response(metric_host, 500, 15);
            write_http_response(stream, 500, "text/plain", b"Internal Error\n").await
        }
        Ok(Some((solved_mode, solved_difficulty))) => {
            state
                .metrics
                .record_host_mitigation(metric_host, "atomine_passed");
            state.metrics.record_host_response(metric_host, 303, 0);
            let pow_blind_l4_ttl = if state.pow_gate_only || matched_origin.mode == "pow_blind_l4" {
                Some(matched_origin.pow_l4_ttl_seconds)
            } else {
                None
            };
            if let Some(ttl) = pow_blind_l4_ttl {
                // H-21: Admit the real external client IP resolved via ConnSourceMap
                // (never admitting shared 127.0.0.1 for proxied external traffic).
                if !effective_peer_ip.is_loopback() || !is_proxied_external_request(&head.headers) {
                    state
                        .pow_l4_gate
                        .admit(effective_peer_ip, &norm_host, ttl, now);
                }
                // Force a fresh TCP connection without setting edge cookies or Alt-Svc
                // so the browser immediately lands on `blind_l4` passthrough on reload.
                let resp = format!(
                    "HTTP/1.1 303 See Other\r\nLocation: {return_to}\r\nAlt-Svc: clear\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(resp.as_bytes()).await.map_err(|_| ())?;
                return stream.flush().await.map_err(|_| ());
            }
            let cookie_val = state.atomine_gate.issue_clearance_cookie_bound(
                &norm_host,
                ua,
                &client_bind,
                solved_mode,
                solved_difficulty,
                now,
                shared_secret.as_ref(),
            );
            let set_cookie_headers = match cookie_scope(&norm_host).1 {
                Some(domain) => format!(
                    "Set-Cookie: {ATOMINE_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0\r\nSet-Cookie: {ATOMINE_COOKIE_NAME}={cookie_val}; Path=/; Domain={domain}; HttpOnly; Secure; SameSite=Lax; Max-Age={ATOMINE_CLEARANCE_TTL_SECS}\r\n"
                ),
                None => format!(
                    "Set-Cookie: {ATOMINE_COOKIE_NAME}={cookie_val}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={ATOMINE_CLEARANCE_TTL_SECS}\r\n"
                ),
            };
            let resp = format!(
                "HTTP/1.1 303 See Other\r\nLocation: {return_to}\r\n{set_cookie_headers}Cache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).await.map_err(|_| ())?;
            stream.flush().await.map_err(|_| ())
        }
        Ok(None) => {
            state
                .metrics
                .record_host_mitigation(metric_host, "atomine_blocked");
            state.metrics.record_host_response(metric_host, 403, 23);
            write_http_response(stream, 403, "text/plain", b"Security check failed.\n").await
        }
    }
}

async fn handle_unfurl_request(
    state: &EdgeProxyState,
    body: &[u8],
) -> (u16, &'static str, Vec<u8>) {
    let Ok(req) = serde_json::from_slice::<UnfurlRequest>(body) else {
        let err = br#"{"error":"invalid_json"}"#.to_vec();
        state.metrics.record_response(400, err.len());
        return (400, "application/json", err);
    };

    let identity = state.current_identity();
    let blocked_ips = state
        .origins
        .read()
        .ok()
        .map(|g| g.blocked_edge_ips().to_vec())
        .unwrap_or_default();

    match unfurl::unfurl_url(
        &req,
        &state.tls_connector,
        &blocked_ips,
        &identity.site_name,
        &state.unfurl_config,
    )
    .await
    {
        Ok(res) => {
            let bytes = serde_json::to_vec(&res).unwrap_or_default();
            state.metrics.record_response(200, bytes.len());
            (200, "application/json", bytes)
        }
        Err(err) => {
            let status = err.status_code();
            let bytes = err.to_error_json();
            state.metrics.record_response(status, bytes.len());
            (status, "application/json", bytes)
        }
    }
}


async fn proxy_http_stream<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
    allow_keep_alive: bool,
) -> Result<bool, ()> {
    if first_header(&head.headers, "x-elektrine-edge-proxy").is_some() {
        state.metrics.record_response(508, 14);
        return write_http_response(client, 508, "text/plain", b"Loop Detected\n")
            .await
            .map(|_| false);
    }

    let host = first_header(&head.headers, "host").unwrap_or("");
    let (origin, rules_snapshot) = match lookup_origin_and_rules(&state.origins, host) {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            state.metrics.record_response(404, 15);
            return write_http_response(client, 404, "text/plain", b"Unknown host\n")
                .await
                .map(|_| false);
        }
        Err(()) => {
            state.metrics.record_response(500, 0);
            return write_http_response(client, 500, "text/plain", b"Internal Error\n")
                .await
                .map(|_| false);
        }
    };

    let metric_host = origin.host.as_str();
    let is_platform = origin.is_platform() || crate::config_sync::is_platform_host(host);

    if origin.billing_paused && !is_platform {
        let body = b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Bandwidth Limit Reached</title></head><body style=\"font-family:monospace;padding:2rem;background:#0c0f14;color:#dce6f0\"><h1>503 Bandwidth Limit Reached</h1><p>Shared-edge forwarding for this site is temporarily paused because its prepaid bandwidth allowance was reached.</p></body></html>";
        state
            .metrics
            .record_host_response(metric_host, 503, body.len());
        return write_http_response(client, 503, "text/html; charset=utf-8", body)
            .await
            .map(|_| false);
    }
    if origin.mode == "blind_l4" {
        state.metrics.record_host_response(metric_host, 421, 20);
        return write_http_response(client, 421, "text/plain", b"Misdirected Request\n")
            .await
            .map(|_| false);
    }
    if origin.mode == "ohttp_relay" {
        state.metrics.record_host_response(metric_host, 403, 21);
        return write_http_response(client, 403, "text/plain", b"OHTTP Relay Required\n")
            .await
            .map(|_| false);
    }

    let ua = first_header(&head.headers, "user-agent").unwrap_or("");
    let (source_token, per_visitor_source, peer_intel, effective_peer_ip) =
        resolve_source_and_peer_info(peer_ip, &head.headers, state);
    let client_bind = atomine_client_binding(peer_ip, effective_peer_ip, &source_token);
    let now = AtomineEdgeGate::unix_now();
    if let Some(region) = peer_intel
        .country
        .as_deref()
        .or(peer_intel.continent.as_deref())
    {
        state.metrics.record_host_region(metric_host, region);
    }

    // Evaluate pre-origin Edge Rules (redirects, Geo, ACL, WAF, rate limits, rewrites, cache opt-in, gate).
    let waf_ctx = WafRequestContext {
        headers: &head.headers,
        body: (!leftover.is_empty()).then_some(leftover.as_slice()),
        peer_intel: Some(&peer_intel),
        is_platform_origin: is_platform,
    };
    let (mut rewrites, cache_rule, force_gate, bypass_gate, rule_difficulty, rule_gate_mode) =
        if !rules_snapshot.is_empty() {
            match evaluate_rules_with_context(
                &rules_snapshot,
                &state.rate_limiter,
                host,
                &head.method,
                &head.path,
                &source_token,
                now,
                Some(&waf_ctx),
            ) {
                RuleOutcome::Redirect { status, location } => {
                    state.metrics.record_host_response(metric_host, status, 0);
                    let reason = default_reason(status);
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nLocation: {location}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    client.write_all(resp.as_bytes()).await.map_err(|_| ())?;
                    return client.flush().await.map_err(|_| ()).map(|_| false);
                }
                RuleOutcome::Deny {
                    status,
                    message,
                    reason,
                } => {
                    let kind = match reason {
                        DenyReason::Waf => "waf",
                        DenyReason::Geo => "geo",
                        DenyReason::Acl => "acl",
                    };
                    state.metrics.record_host_mitigation(metric_host, kind);
                    return write_origin_error_response(
                        client,
                        state,
                        &origin,
                        status,
                        message.as_bytes(),
                        None,
                    )
                    .await
                    .map(|_| false);
                }
                RuleOutcome::RateLimited { retry_after_secs } => {
                    state.metrics.record_host_mitigation(metric_host, "rate_limit");
                    return write_origin_error_response(
                        client,
                        state,
                        &origin,
                        429,
                        b"Too Many Requests\n",
                        Some(retry_after_secs),
                    )
                    .await
                    .map(|_| false);
                }
                RuleOutcome::Allow {
                    rewrites,
                    cache,
                    force_atomine_gate,
                    bypass_atomine_gate,
                    atomine_difficulty,
                    atomine_mode,
                } => (
                    rewrites,
                    cache,
                    force_atomine_gate,
                    bypass_atomine_gate,
                    atomine_difficulty,
                    atomine_mode,
                ),
            }
        } else {
            (HeaderRewrites::default(), None, false, false, None, None)
        };
    if is_platform {
        rewrites.request.clear();
        rewrites.response.clear();
    }

    // Native Rust Atomine PoW gate for public and platform origins (record gate, rule gate,
    // or adaptive under-attack auto-trigger). Exemptions come from universal RFC/edge/feed
    // paths, signed ConfigBundle per-origin allowlists, or explicit `bypass_atomine` Edge Rules.
    let mut consumed_edge_auth = false;
    let is_public_or_platform = matches!(origin.origin_type.as_str(), "public" | "platform");
    let adaptive_diff = if is_public_or_platform
        && state.atomine_gate_enabled
        && !is_static_or_edge_plumbing_path(&head.path)
    {
        state.adaptive_gate.as_ref().and_then(|adaptive| {
            adaptive.observe(metric_host, &source_token, now, state.atomine_gate.difficulty)
        })
    } else {
        None
    };
    let is_pow_blind_l4 = state.pow_gate_only || origin.mode == "pow_blind_l4";
    let normalized_rule_diff = rule_difficulty.map(|d| {
        if state.atomine_gate.algorithm == PowAlgorithm::Argon2id && d > 14 {
            // Translate legacy SHA-256 scale rule difficulties (16..26) onto Argon2id scale (8..12).
            (8 + d.saturating_sub(16) / 2).clamp(1, 12)
        } else {
            d
        }
    });
    let effective_difficulty = normalized_rule_diff.into_iter().chain(adaptive_diff).max();
    let required_difficulty = effective_difficulty
        .map(|d| {
            d.max(state.atomine_gate.difficulty)
                .clamp(1, state.atomine_gate.algorithm.max_difficulty())
        })
        .unwrap_or(state.atomine_gate.difficulty);
    let gate_active = is_pow_blind_l4
        || (is_public_or_platform
            && state.atomine_gate_enabled
            && (origin.atomine_gate || force_gate || adaptive_diff.is_some()));
    let gate_exempt = !is_pow_blind_l4
        && gate_active
        && is_atomine_exempt_for_origin(
            &origin,
            &head.method,
            &head.path,
            &head.headers,
            bypass_gate,
        );
    if gate_exempt
        && state.exempt_rate_limit_per_min > 0
        && !is_static_or_edge_plumbing_path(&head.path)
        && !state.rate_limiter.check_and_increment(
            RL_RULE_EXEMPT_DEFAULT,
            metric_host,
            &source_token,
            now,
            60,
            state.exempt_rate_limit_per_min,
        )
    {
        return write_origin_error_response(
            client,
            state,
            &origin,
            429,
            b"Too Many Requests\n",
            Some(60),
        )
        .await
        .map(|_| false);
    }
    let bare_path = head.path.split('?').next().unwrap_or("/");
    let is_auth_or_write_entry = matches!(
        bare_path,
        "/login" | "/register" | "/lite/login" | "/lite/register" | "/password/reset" | "/search"
    ) || bare_path.starts_with("/login/")
        || bare_path.starts_with("/register/")
        || bare_path.starts_with("/password/reset/");
    let seo_crawler_exempt = gate_active
        && !gate_exempt
        && !force_gate
        && adaptive_diff.is_none()
        && !is_auth_or_write_entry
        && is_verified_seo_crawler_request(
            effective_peer_ip,
            &head.method,
            &head.headers,
            &state.verified_crawler_cidrs,
        );
    if seo_crawler_exempt
        && !state.rate_limiter.check_and_increment(
            RL_RULE_SEO_CRAWLER,
            metric_host,
            &source_token,
            now,
            60,
            DEFAULT_SEO_CRAWLER_RATE_LIMIT_PER_MIN,
        )
    {
        return write_origin_error_response(
            client,
            state,
            &origin,
            429,
            b"Too Many Requests\n",
            Some(60),
        )
        .await
        .map(|_| false);
    }
    // M-24: Gate link-preview UA exemption on adaptive_diff.is_none() and !is_auth_or_write_entry.
    if !is_pow_blind_l4
        && gate_active
        && !gate_exempt
        && !seo_crawler_exempt
        && !force_gate
        && adaptive_diff.is_none()
        && !is_auth_or_write_entry
        && is_link_preview_bot_request(&head.method, &head.headers)
    {
        return handle_link_preview_bot_request(
            client,
            state,
            &origin,
            host,
            head,
            &rewrites,
            &source_token,
            per_visitor_source,
            now,
        )
        .await
        .map(|_| false);
    }
    if is_pow_blind_l4 && seo_crawler_exempt {
        if !effective_peer_ip.is_loopback() || !is_proxied_external_request(&head.headers) {
            state
                .pow_l4_gate
                .admit(effective_peer_ip, host, origin.pow_l4_ttl_seconds, now);
        }
        let return_to = safe_return_to(&head.path);
        state.metrics.record_host_response(metric_host, 303, 0);
        let resp = format!(
            "HTTP/1.1 303 See Other\r\nLocation: {return_to}\r\nAlt-Svc: clear\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        client.write_all(resp.as_bytes()).await.map_err(|_| ())?;
        return client.flush().await.map_err(|_| ()).map(|_| false);
    }
    if gate_active && !gate_exempt && !seo_crawler_exempt {
        match evaluate_atomine_gate(
            state,
            host,
            &head.method,
            &head.path,
            ua,
            &client_bind,
            &head.headers,
            now,
            rule_gate_mode,
            required_difficulty,
        )
        .await
        {
            AtomineGateVerdict::Pass {
                consumed_edge_auth: consumed,
            } => {
                consumed_edge_auth = consumed;
                state
                    .metrics
                    .record_host_mitigation(metric_host, "atomine_passed");
                if is_pow_blind_l4 {
                    // Valid Attested RLN token or clearance cookie unlocks blind_l4
                    // and forces a fresh TCP connection; never proxy over L7.
                    if !effective_peer_ip.is_loopback()
                        || !is_proxied_external_request(&head.headers)
                    {
                        state.pow_l4_gate.admit(
                            effective_peer_ip,
                            host,
                            origin.pow_l4_ttl_seconds,
                            now,
                        );
                    }
                    let return_to = safe_return_to(&head.path);
                    state.metrics.record_host_response(metric_host, 303, 0);
                    let resp = format!(
                        "HTTP/1.1 303 See Other\r\nLocation: {return_to}\r\nAlt-Svc: clear\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    client.write_all(resp.as_bytes()).await.map_err(|_| ())?;
                    return client.flush().await.map_err(|_| ()).map(|_| false);
                }
            }
            AtomineGateVerdict::RlnSlashed {
                slashed_commitment_hex,
            } => {
                state
                    .metrics
                    .record_host_mitigation(metric_host, "atomine_blocked");
                let resp_body = serde_json::json!({
                    "error": "rln_slashed",
                    "slashed_commitment_hex": slashed_commitment_hex,
                })
                .to_string();
                state
                    .metrics
                    .record_host_response(metric_host, 403, resp_body.len());
                return write_http_response(
                    client,
                    403,
                    "application/json",
                    resp_body.as_bytes(),
                )
                .await
                .map(|_| false);
            }
            AtomineGateVerdict::RlnRejected { reason } => {
                state
                    .metrics
                    .record_host_mitigation(metric_host, "atomine_blocked");
                let resp_body = serde_json::json!({
                    "error": "rln_rejected",
                    "reason": reason,
                })
                .to_string();
                state
                    .metrics
                    .record_host_response(metric_host, 403, resp_body.len());
                return write_http_response(
                    client,
                    403,
                    "application/json",
                    resp_body.as_bytes(),
                )
                .await
                .map(|_| false);
            }
            AtomineGateVerdict::Challenge {
                shared_secret,
                wasm_integrity_json,
            } => {
                if head.method == "GET" || head.method == "HEAD" {
                    state
                        .metrics
                        .record_host_mitigation(metric_host, "atomine_issued");
                    state.metrics.record_host_response(metric_host, 200, 0);
                    let html = match rule_gate_mode {
                        Some(AtomineGateMode::Captcha) => {
                            let (tok, svg) = state.atomine_gate.issue_captcha_bound(
                                host,
                                ua,
                                &client_bind,
                                now,
                                shared_secret.as_ref(),
                                false,
                            );
                            state.atomine_gate.render_captcha_html_with_meta(
                                host,
                                &head.path,
                                &tok,
                                &svg,
                                None,
                                wasm_integrity_json.as_deref(),
                            )
                        }
                        Some(AtomineGateMode::Both) => {
                            let chal = state.atomine_gate.issue_challenge_bound(
                                host,
                                ua,
                                &client_bind,
                                now,
                                shared_secret.as_ref(),
                                effective_difficulty,
                            );
                            let (tok, svg) = state.atomine_gate.issue_captcha_bound(
                                host,
                                ua,
                                &client_bind,
                                now,
                                shared_secret.as_ref(),
                                true,
                            );
                            state.atomine_gate.render_captcha_html_with_meta(
                                host,
                                &head.path,
                                &tok,
                                &svg,
                                Some(&chal),
                                wasm_integrity_json.as_deref(),
                            )
                        }
                        None | Some(AtomineGateMode::Pow) => {
                            let chal = state.atomine_gate.issue_challenge_bound(
                                host,
                                ua,
                                &client_bind,
                                now,
                                shared_secret.as_ref(),
                                effective_difficulty,
                            );
                            state.atomine_gate.render_challenge_html_with_meta(
                                host,
                                &head.path,
                                &chal,
                                wasm_integrity_json.as_deref(),
                            )
                        }
                    };
                    let keep = allow_keep_alive && leftover.is_empty();
                    let conn_hdr = if keep {
                        "Connection: keep-alive\r\nKeep-Alive: timeout=30, max=200"
                    } else {
                        "Connection: close"
                    };
                    let alt_svc_hdr = if state.is_h3_allowed_for_host(host) {
                        ""
                    } else {
                        "Alt-Svc: clear\r\n"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{alt_svc_hdr}Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\nCache-Control: no-store\r\nContent-Length: {}\r\n{conn_hdr}\r\n\r\n",
                        html.len()
                    );
                    client.write_all(resp.as_bytes()).await.map_err(|_| ())?;
                    if head.method != "HEAD" {
                        client.write_all(&html).await.map_err(|_| ())?;
                    }
                    return client.flush().await.map_err(|_| ()).map(|_| keep);
                }
                state
                    .metrics
                    .record_host_mitigation(metric_host, "atomine_blocked");
                state.metrics.record_host_response(metric_host, 403, 20);
                return write_http_response(client, 403, "text/plain", b"Verification Failed\n")
                    .await
                    .map(|_| false);
            }
        }
    }

    // Hard fail-closed invariant: `pow_blind_l4` / PoW-gate-only connections NEVER
    // proxy HTTP requests to the customer origin over L7.
    if is_pow_blind_l4 {
        state.metrics.record_host_response(metric_host, 403, 22);
        return write_http_response(client, 403, "text/plain", b"Verification Required\n")
            .await
            .map(|_| false);
    }

    // Opt-in RAM cache lookup (strictly GET/HEAD without Authorization/Cookie).
    let cache_lookup_key = if state.cache_enabled
        && let Some(policy) = cache_rule
        && EdgeResponseCache::is_cacheable_request(&head.method, &head.headers)
    {
        let key = EdgeResponseCache::build_key_with_epoch(
            host,
            &head.path,
            &head.headers,
            origin.cache_epoch,
        );
        if let Some(hit) = state.cache.get(&key) {
            state.metrics.record_host_cache(metric_host, true);
            let keep = allow_keep_alive && leftover.is_empty();
            return write_cached_response_with_keep_alive(
                client,
                state,
                host,
                metric_host,
                is_platform,
                &head.method,
                hit,
                &rewrites,
                "HIT",
                keep,
            )
            .await
            .map(|_| keep);
        }
        state.metrics.record_host_cache(metric_host, false);
        Some((key, policy.ttl_seconds))
    } else {
        None
    };

    let request_framing = match inspect_body_framing(&head.headers) {
        Ok(f) => f,
        Err(()) => {
            state.metrics.record_host_response(metric_host, 400, 12);
            return write_http_response(client, 400, "text/plain", b"Bad Request\n")
                .await
                .map(|_| false);
        }
    };

    let is_ws_upgrade = is_websocket_upgrade(&head.headers);
    let strip_client_ip = if is_platform {
        true
    } else {
        origin.effective_strip_client_ip()
    };
    let forward_host = if !is_platform && origin.origin_type == "public" {
        origin
            .origin_host_header
            .as_deref()
            .filter(|h| !h.starts_with("*.") && crate::config_sync::is_valid_rfc9110_host_header(h))
            .unwrap_or(host)
    } else {
        host
    };

    let edge_source_auth =
        if origin.is_platform_origin_type() && origin.send_edge_source_token && per_visitor_source {
            state
                .source_hasher
                .sign_source_token(&source_token)
                .map(|sig| (source_token.as_str(), sig))
        } else {
            None
        };

    let origin_auth_header = origin
        .origin_auth_secret
        .as_deref()
        .map(|sec| sign_origin_auth_header(sec, &head.method, forward_host, &head.path, now));

    let mut upstream_headers: Vec<(String, String)> = if consumed_edge_auth {
        strip_consumed_edge_auth_headers(&head.headers)
    } else {
        head.headers.clone()
    };

    let mut effective_request_rewrites: Vec<(String, String)> = if is_platform {
        rewrites
            .request
            .iter()
            .filter(|(k, _)| {
                let lower = k.to_ascii_lowercase();
                !IP_STRIP_HEADERS.contains(&lower.as_str())
            })
            .cloned()
            .collect()
    } else {
        rewrites.request.clone()
    };
    let req_path_only = head.path.split('?').next().unwrap_or(head.path.as_str());
    let is_split_xor_path = matches!(
        req_path_only,
        "/api/split-xor/v1/exchange" | "/api/split-xor/v1/ws"
    );
    let mut buffered_split_body: Option<Vec<u8>> = None;
    let mut leftover = leftover;
    if matches!(origin.origin_type.as_str(), "platform" | "public") && is_split_xor_path {
        let body_sha256_hex = if is_ws_upgrade {
            EMPTY_BODY_SHA256_HEX.to_string()
        } else {
            let body_bytes = match read_framed_request_body(
                client,
                std::mem::take(&mut leftover),
                request_framing,
                MAX_SPLIT_XOR_BODY_BYTES,
                state.stream_idle_timeout,
            )
            .await
            {
                Ok(b) => b,
                Err(status) => {
                    let msg = if status == 413 {
                        b"Payload Too Large\n".as_slice()
                    } else {
                        b"Bad Request\n".as_slice()
                    };
                    state.metrics.record_response(status, msg.len());
                    return write_http_response(client, status, "text/plain", msg)
                        .await
                        .map(|_| false);
                }
            };
            let digest = crate::attest::sha256_hex(&body_bytes);
            // Normalize body framing headers to match the exact buffered bytes whose digest is signed.
            upstream_headers.retain(|(k, _)| {
                !k.eq_ignore_ascii_case("transfer-encoding")
                    && !k.eq_ignore_ascii_case("content-length")
            });
            if !body_bytes.is_empty()
                || matches!(head.method.as_str(), "POST" | "PUT" | "PATCH")
            {
                upstream_headers.push(("Content-Length".to_string(), body_bytes.len().to_string()));
            }
            buffered_split_body = Some(body_bytes);
            digest
        };

        let site_name = state
            .identity
            .read()
            .map(|id| id.site_name.clone())
            .unwrap_or_default();
        if !site_name.is_empty() {
            effective_request_rewrites.push((EDGE_SPLIT_TAG_HEADER.to_string(), site_name.clone()));
            let split_secret = origin
                .split_edge_auth_key
                .as_deref()
                .or(origin.origin_auth_secret.as_deref());
            if let Some(sec) = split_secret
                && let Some(split_auth) = sign_split_edge_auth_header(
                    sec,
                    &site_name,
                    &head.method,
                    forward_host,
                    &head.path,
                    &body_sha256_hex,
                    now,
                )
            {
                effective_request_rewrites
                    .push((EDGE_SPLIT_TAG_AUTH_HEADER.to_string(), split_auth));
            }
        }
    }

    let upstream_pool_key = if !is_ws_upgrade {
        platform_upstream_pool_key(state, &origin, host)
    } else {
        None
    };
    let use_upstream_ka = upstream_pool_key.is_some();

    let out_head = build_upstream_request_head_with_ka(
        &head.method,
        &head.path,
        forward_host,
        &upstream_headers,
        &effective_request_rewrites,
        strip_client_ip,
        is_platform || origin.origin_type == "public",
        is_platform,
        is_ws_upgrade,
        use_upstream_ka,
        edge_source_auth
            .as_ref()
            .map(|(tok, sig)| (*tok, sig.as_str())),
        origin_auth_header.as_deref(),
    );

    let can_retry_backup = !is_platform
        && origin.origin_type == "public"
        && !origin.backup_origin_urls.is_empty()
        && !is_ws_upgrade
        && matches!(head.method.as_str(), "GET" | "HEAD" | "OPTIONS")
        && request_framing == BodyFraming::None;

    let req_body_clean_for_ka = match request_framing {
        BodyFraming::None => leftover.is_empty(),
        BodyFraming::ContentLength(len) => leftover.len() <= len,
        BodyFraming::Chunked => false,
    };
    let can_keep_alive_req = allow_keep_alive && !is_ws_upgrade && req_body_clean_for_ka;

    // A pooled idle socket can only be reused safely when the entire request
    // body is already in memory (so a stale pooled socket closed by upstream
    // can be retried transparently on a fresh connection without losing bytes).
    let in_memory_body: Option<Vec<u8>> = if let Some(ref b) = buffered_split_body {
        Some(b.clone())
    } else {
        match request_framing {
            BodyFraming::None => Some(Vec::new()),
            BodyFraming::ContentLength(len) if leftover.len() >= len => {
                Some(leftover[..len].to_vec())
            }
            _ => None,
        }
    };

    let total_origin_targets = if !is_platform && origin.origin_type == "public" {
        1 + origin.backup_origin_urls.len()
    } else {
        1
    };
    let origin_target_order = if total_origin_targets > 1 {
        state
            .origin_health
            .ordered_targets(host, &origin.lb_strategy, total_origin_targets, now)
    } else {
        vec![0]
    };
    let mut active_target_idx = origin_target_order[0];

    let (mut upstream, mut upstream_reused) = if let (Some(pkey), true) =
        (&upstream_pool_key, in_memory_body.is_some())
    {
        if let Some(pooled) = state.upstream_pool.pop(pkey).await {
            (pooled, true)
        } else {
            match connect_origin_upstream(state, &origin, host, active_target_idx).await {
                Ok(s) => (s, false),
                Err(_) => {
                    if let Some((ref key, _)) = cache_lookup_key
                        && let Some(stale) = state.cache.get_stale(key)
                    {
                        return write_cached_response_with_keep_alive(
                            client,
                            state,
                            host,
                            metric_host,
                            is_platform,
                            &head.method,
                            stale,
                            &rewrites,
                            "STALE",
                            can_keep_alive_req,
                        )
                        .await
                        .map(|_| can_keep_alive_req);
                    }
                    return write_origin_error_response(
                        client,
                        state,
                        &origin,
                        502,
                        b"Bad Gateway\n",
                        None,
                    )
                    .await
                    .map(|_| false);
                }
            }
        }
    } else {
        let mut connected = None;
        for &target_idx in &origin_target_order {
            match connect_origin_upstream(state, &origin, host, target_idx).await {
                Ok(s) => {
                    active_target_idx = target_idx;
                    connected = Some(s);
                    break;
                }
                Err(_) => {
                    if total_origin_targets > 1 {
                        state.origin_health.record_failure(host, target_idx, now);
                    }
                }
            }
        }
        match connected {
            Some(s) => (s, false),
            None => {
                if let Some((ref key, _)) = cache_lookup_key
                    && let Some(stale) = state.cache.get_stale(key)
                {
                    return write_cached_response_with_keep_alive(
                        client,
                        state,
                        host,
                        metric_host,
                        is_platform,
                        &head.method,
                        stale,
                        &rewrites,
                        "STALE",
                        can_keep_alive_req,
                    )
                    .await
                    .map(|_| can_keep_alive_req);
                }
                return write_origin_error_response(
                    client,
                    state,
                    &origin,
                    502,
                    b"Bad Gateway\n",
                    None,
                )
                .await
                .map(|_| false);
            }
        }
    };

    let mut upstream_head = if let Some(ref body_bytes) = in_memory_body {
        let mut attempt_result = Err(());
        for attempt in 0..2 {
            let write_ok = upstream.write_all(out_head.as_bytes()).await.is_ok()
                && (body_bytes.is_empty()
                    || timeout(state.stream_idle_timeout, upstream.write_all(body_bytes))
                        .await
                        .map_err(|_| ())
                        .and_then(|r| r.map_err(|_| ()))
                        .is_ok())
                && upstream.flush().await.is_ok();
            if write_ok {
                if is_ws_upgrade {
                    return proxy_websocket_handshake_and_tunnel(
                        client,
                        upstream,
                        state,
                        metric_host,
                        is_platform,
                    )
                    .await
                    .map(|_| false);
                }
                match read_upstream_response_head(
                    &mut upstream,
                    MAX_HTTP_HEAD_BYTES,
                    UPSTREAM_HEAD_TIMEOUT,
                )
                .await
                {
                    Ok(resp_head) => {
                        attempt_result = Ok(resp_head);
                        break;
                    }
                    Err(_) if upstream_reused && attempt == 0 => {
                        if let Ok(fresh) = connect_origin_upstream(state, &origin, host, 0).await {
                            upstream = fresh;
                            upstream_reused = false;
                            continue;
                        }
                        break;
                    }
                    Err(_) => break,
                }
            } else if upstream_reused && attempt == 0 {
                if let Ok(fresh) = connect_origin_upstream(state, &origin, host, 0).await {
                    upstream = fresh;
                    upstream_reused = false;
                    continue;
                }
                break;
            } else {
                break;
            }
        }
        attempt_result
    } else {
        if upstream.write_all(out_head.as_bytes()).await.is_err() {
            if let Some((ref key, _)) = cache_lookup_key
                && let Some(stale) = state.cache.get_stale(key)
            {
                return write_cached_response_with_keep_alive(
                    client,
                    state,
                    host,
                    metric_host,
                    is_platform,
                    &head.method,
                    stale,
                    &rewrites,
                    "STALE",
                    can_keep_alive_req,
                )
                .await
                .map(|_| can_keep_alive_req);
            }
            return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
                .await
                .map(|_| false);
        }

        if is_ws_upgrade {
            if !leftover.is_empty() && upstream.write_all(&leftover).await.is_err() {
                return write_origin_error_response(
                    client,
                    state,
                    &origin,
                    502,
                    b"Bad Gateway\n",
                    None,
                )
                .await
                .map(|_| false);
            }
            if upstream.flush().await.is_err() {
                return write_origin_error_response(
                    client,
                    state,
                    &origin,
                    502,
                    b"Bad Gateway\n",
                    None,
                )
                .await
                .map(|_| false);
            }
            return proxy_websocket_handshake_and_tunnel(
                client,
                upstream,
                state,
                metric_host,
                is_platform,
            )
            .await
            .map(|_| false);
        }

        if stream_request_body(
            client,
            &mut upstream,
            leftover,
            request_framing,
            state.stream_idle_timeout,
        )
        .await
        .is_err()
        {
            return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
                .await
                .map(|_| false);
        }
        if upstream.flush().await.is_err() {
            return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
                .await
                .map(|_| false);
        }

        read_upstream_response_head(&mut upstream, MAX_HTTP_HEAD_BYTES, UPSTREAM_HEAD_TIMEOUT)
            .await
    };

    // On idempotent requests, fail over to remaining configured origins if the selected
    // origin fails to respond or returns 502/503/504, updating per-target health state.
    if total_origin_targets > 1 {
        let initial_bad = match &upstream_head {
            Err(_) => true,
            Ok((st, _, _, _)) => matches!(*st, 502..=504),
        };
        if initial_bad {
            state
                .origin_health
                .record_failure(host, active_target_idx, now);
        } else {
            state.origin_health.record_success(host, active_target_idx);
        }
        if can_retry_backup && initial_bad {
            for &candidate_idx in &origin_target_order {
                if candidate_idx == active_target_idx {
                    continue;
                }
                if let Ok(mut backup_stream) =
                    connect_origin_upstream(state, &origin, host, candidate_idx).await
                    && backup_stream.write_all(out_head.as_bytes()).await.is_ok()
                    && backup_stream.flush().await.is_ok()
                {
                    let backup_head = read_upstream_response_head(
                        &mut backup_stream,
                        MAX_HTTP_HEAD_BYTES,
                        UPSTREAM_HEAD_TIMEOUT,
                    )
                    .await;
                    if let Ok((st, _, _, _)) = &backup_head
                        && !matches!(*st, 502..=504)
                    {
                        state.origin_health.record_success(host, candidate_idx);
                        upstream = backup_stream;
                        upstream_head = backup_head;
                        break;
                    }
                    state.origin_health.record_failure(host, candidate_idx, now);
                } else {
                    state.origin_health.record_failure(host, candidate_idx, now);
                }
            }
        }
    }

    let Ok((status, reason, resp_headers, resp_leftover)) = upstream_head else {
        if let Some((ref key, _)) = cache_lookup_key
            && let Some(stale) = state.cache.get_stale(key)
        {
            return write_cached_response_with_keep_alive(
                client,
                state,
                host,
                metric_host,
                is_platform,
                &head.method,
                stale,
                &rewrites,
                "STALE",
                can_keep_alive_req,
            )
            .await
            .map(|_| can_keep_alive_req);
        }
        return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
            .await
            .map(|_| false);
    };

    // Strict RFC 9112 upstream response header framing validation before forwarding
    // or caching any bytes: reject TE+CL conflicts, conflicting CLs, non-canonical TE,
    // or Connection headers nominating transfer-encoding / content-length.
    let framing = match validate_upstream_response_framing(&resp_headers) {
        Ok(f) => f,
        Err(()) => {
            return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
                .await
                .map(|_| false);
        }
    };
    let expected_cl = framing.expected_cl;
    let has_chunked_te = framing.has_chunked_te;

    if matches!(status, 502..=504) {
        if let Some((ref key, _)) = cache_lookup_key
            && let Some(stale) = state.cache.get_stale(key)
        {
            return write_cached_response_with_keep_alive(
                client,
                state,
                host,
                metric_host,
                is_platform,
                &head.method,
                stale,
                &rewrites,
                "STALE",
                can_keep_alive_req,
            )
            .await
            .map(|_| can_keep_alive_req);
        }
        if origin.custom_error_pages.contains_key(&status.to_string()) {
            return write_origin_error_response(
                client,
                state,
                &origin,
                status,
                format!("{reason}\n").as_bytes(),
                None,
            )
            .await
            .map(|_| false);
        }
    }

    let bodyless = head.method == "HEAD"
        || status == 204
        || status == 304
        || (100..200).contains(&status);
    let upstream_wants_close = resp_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection")
            && v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("close"))
    });
    let can_reuse_upstream =
        use_upstream_ka && !upstream_wants_close && !(100..200).contains(&status);

    let cache_miss_hdr = cache_lookup_key.is_some();
    let mut initial_body = resp_leftover;
    if head.method == "GET"
        && let Some((ref cache_key, ttl_seconds)) = cache_lookup_key
        && !bodyless
        && EdgeResponseCache::is_cacheable_response(status, &resp_headers)
        && !has_chunked_te
    {
        if let Some(cl) = expected_cl.filter(|len| *len <= MAX_CACHE_ENTRY_BYTES)
            && can_reuse_upstream
        {
            let Ok((full_body, clean_boundary)) = try_buffer_for_cache_exact(
                &mut upstream,
                &initial_body,
                cl,
                state.stream_idle_timeout,
            )
            .await
            else {
                return write_origin_error_response(
                    client,
                    state,
                    &origin,
                    502,
                    b"Bad Gateway\n",
                    None,
                )
                .await
                .map(|_| false);
            };
            if !clean_boundary || full_body.len() != cl {
                return write_origin_error_response(
                    client,
                    state,
                    &origin,
                    502,
                    b"Bad Gateway\n",
                    None,
                )
                .await
                .map(|_| false);
            }
            if let Some(ref pkey) = upstream_pool_key {
                state.upstream_pool.put(pkey.clone(), upstream).await;
            }
            state.cache.put_with_stale(
                cache_key.clone(),
                status,
                reason.clone(),
                resp_headers.clone(),
                full_body.clone(),
                ttl_seconds,
                origin.stale_if_error_seconds,
            );
            return write_proxied_head_and_body_with_keep_alive(
                client,
                state,
                host,
                metric_host,
                is_platform,
                status,
                &reason,
                &resp_headers,
                &rewrites.response,
                Some("MISS"),
                &full_body,
                can_keep_alive_req,
            )
            .await
            .map(|_| can_keep_alive_req);
        } else if !can_reuse_upstream
            && expected_cl.is_none_or(|len| len <= MAX_CACHE_ENTRY_BYTES)
        {
            match try_buffer_for_cache(&mut upstream, &initial_body, state.stream_idle_timeout)
                .await
            {
                Ok(CacheBufferOutcome::Complete(full_body)) => {
                    if expected_cl.is_some_and(|cl| full_body.len() != cl) {
                        return write_origin_error_response(
                            client,
                            state,
                            &origin,
                            502,
                            b"Bad Gateway\n",
                            None,
                        )
                        .await
                        .map(|_| false);
                    }
                    state.cache.put_with_stale(
                        cache_key.clone(),
                        status,
                        reason.clone(),
                        resp_headers.clone(),
                        full_body.clone(),
                        ttl_seconds,
                        origin.stale_if_error_seconds,
                    );
                    return write_proxied_head_and_body_with_keep_alive(
                        client,
                        state,
                        host,
                        metric_host,
                        is_platform,
                        status,
                        &reason,
                        &resp_headers,
                        &rewrites.response,
                        Some("MISS"),
                        &full_body,
                        can_keep_alive_req,
                    )
                    .await
                    .map(|_| can_keep_alive_req);
                }
                Ok(CacheBufferOutcome::Overflow(buffered)) => {
                    if expected_cl.is_some() {
                        // Upstream declared Content-Length <= MAX_CACHE_ENTRY_BYTES but sent
                        // more bytes than MAX_CACHE_ENTRY_BYTES: reject framing mismatch.
                        return write_origin_error_response(
                            client,
                            state,
                            &origin,
                            502,
                            b"Bad Gateway\n",
                            None,
                        )
                        .await
                        .map(|_| false);
                    }
                    initial_body = buffered;
                }
                Err(()) => {
                    return write_origin_error_response(
                        client,
                        state,
                        &origin,
                        502,
                        b"Bad Gateway\n",
                        None,
                    )
                    .await
                    .map(|_| false);
                }
            }
        }
    }

    let unframed_eof = !bodyless && !has_chunked_te && expected_cl.is_none();
    let resp_keep_alive =
        can_keep_alive_req && !unframed_eof && (bodyless || expected_cl.is_some() || has_chunked_te);

    let resp_head_bytes = build_response_head_bytes(
        status,
        &reason,
        &resp_headers,
        &rewrites.response,
        cache_miss_hdr.then_some("MISS"),
        resp_keep_alive,
        state.is_h3_allowed_for_host(host),
        None,
    );

    if client.write_all(&resp_head_bytes).await.is_err() {
        return Err(());
    }

    let mut forwarded_bytes = 0usize;
    let mut copy_ok = true;
    let mut clean_framing = false;
    let mut return_upstream_to_pool = false;
    if bodyless {
        clean_framing = initial_body.is_empty();
        return_upstream_to_pool = can_reuse_upstream && initial_body.is_empty();
    } else if has_chunked_te {
        match copy_chunked_with_idle_timeout(
            &mut upstream,
            client,
            &initial_body,
            state.stream_idle_timeout,
        )
        .await
        {
            Ok((copied, clean_boundary)) => {
                forwarded_bytes = copied;
                clean_framing = clean_boundary;
                return_upstream_to_pool = can_reuse_upstream && clean_boundary;
            }
            Err(_) => {
                copy_ok = false;
            }
        }
    } else if let Some(cl) = expected_cl {
        let excess_in_initial = initial_body.len() > cl;
        let take = initial_body.len().min(cl);
        if take > 0 {
            if timeout(state.stream_idle_timeout, client.write_all(&initial_body[..take]))
                .await
                .is_err()
            {
                return Err(());
            }
            forwarded_bytes = take;
        }
        let remaining = cl.saturating_sub(take);
        if remaining > 0 {
            match copy_exact_with_idle_timeout(
                &mut upstream,
                client,
                remaining,
                state.stream_idle_timeout,
            )
            .await
            {
                Ok(copied) => {
                    forwarded_bytes = forwarded_bytes.saturating_add(copied);
                }
                Err(_) => {
                    copy_ok = false;
                }
            }
        }
        clean_framing = copy_ok && !excess_in_initial && forwarded_bytes == cl;
        return_upstream_to_pool = can_reuse_upstream && clean_framing;
    } else {
        // Unframed EOF-delimited body: headers already emitted Connection: close and
        // downstream connection will always close after copying.
        debug_assert!(!resp_keep_alive);
        if !initial_body.is_empty() {
            forwarded_bytes = forwarded_bytes.saturating_add(initial_body.len());
            if timeout(state.stream_idle_timeout, client.write_all(&initial_body))
                .await
                .is_err()
            {
                return Err(());
            }
        }
        match copy_with_idle_timeout(&mut upstream, client, state.stream_idle_timeout).await {
            Ok(copied) => {
                forwarded_bytes =
                    forwarded_bytes.saturating_add(usize::try_from(copied).unwrap_or(0));
            }
            Err(_) => {
                copy_ok = false;
            }
        }
    }

    if return_upstream_to_pool && let Some(ref pkey) = upstream_pool_key {
        state.upstream_pool.put(pkey.clone(), upstream).await;
    }

    state
        .metrics
        .record_host_response(metric_host, status, forwarded_bytes);
    if !is_platform {
        state
            .metrics
            .record_host_forwarded_bytes(metric_host, forwarded_bytes as u64);
    }
    client.flush().await.map_err(|_| ())?;
    let keep_after = resp_keep_alive && copy_ok && clean_framing;
    Ok(keep_after)
}

enum CacheBufferOutcome {
    Complete(Vec<u8>),
    Overflow(Vec<u8>),
}

async fn try_buffer_for_cache_exact(
    upstream: &mut UpstreamStream,
    leftover: &[u8],
    expected_len: usize,
    idle_timeout: Duration,
) -> Result<(Vec<u8>, bool), ()> {
    if leftover.len() > expected_len {
        return Ok((leftover[..expected_len].to_vec(), false));
    }
    let mut body = Vec::with_capacity(expected_len.min(64 * 1024));
    body.extend_from_slice(leftover);
    let mut chunk = [0u8; 8192];
    while body.len() < expected_len {
        let want = (expected_len - body.len()).min(chunk.len());
        let n = timeout(idle_timeout, upstream.read(&mut chunk[..want]))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok((body, true))
}

async fn copy_exact_with_idle_timeout<R, W>(
    reader: &mut R,
    writer: &mut W,
    expected_len: usize,
    idle_timeout: Duration,
) -> Result<usize, ()>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = [0u8; 16 * 1024];
    let mut copied = 0usize;
    while copied < expected_len {
        let want = (expected_len - copied).min(buf.len());
        let n = timeout(idle_timeout, reader.read(&mut buf[..want]))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        timeout(idle_timeout, writer.write_all(&buf[..n]))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        copied = copied.saturating_add(n);
    }
    Ok(copied)
}

async fn copy_chunked_with_idle_timeout<R, W>(
    reader: &mut R,
    writer: &mut W,
    leftover: &[u8],
    idle_timeout: Duration,
) -> Result<(usize, bool), ()>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = leftover.to_vec();
    let mut tmp = [0u8; 8192];
    let mut forwarded = 0usize;

    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 4096 {
                return Err(());
            }
            let n = timeout(idle_timeout, reader.read(&mut tmp))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        if buf[..line_end].contains(&b'\r') || buf[..line_end].contains(&b'\n') {
            return Err(());
        }
        let size_line = std::str::from_utf8(&buf[..line_end]).map_err(|_| ())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(());
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;

        timeout(idle_timeout, writer.write_all(&buf[..line_end + 2]))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        forwarded = forwarded.saturating_add(line_end + 2);
        buf.drain(..line_end + 2);

        if chunk_len == 0 {
            loop {
                if buf.starts_with(b"\r\n") {
                    timeout(idle_timeout, writer.write_all(b"\r\n"))
                        .await
                        .map_err(|_| ())?
                        .map_err(|_| ())?;
                    forwarded = forwarded.saturating_add(2);
                    buf.drain(..2);
                    return Ok((forwarded, buf.is_empty()));
                }
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    if has_bare_cr_or_lf(&buf[..end]) {
                        return Err(());
                    }
                    timeout(idle_timeout, writer.write_all(&buf[..end]))
                        .await
                        .map_err(|_| ())?
                        .map_err(|_| ())?;
                    forwarded = forwarded.saturating_add(end);
                    buf.drain(..end);
                    return Ok((forwarded, buf.is_empty()));
                }
                if buf.len() > 16 * 1024 {
                    return Err(());
                }
                let n = timeout(idle_timeout, reader.read(&mut tmp))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                if n == 0 {
                    return Err(());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        let mut sent_payload = 0usize;
        if !buf.is_empty() {
            let take = buf.len().min(chunk_len);
            timeout(idle_timeout, writer.write_all(&buf[..take]))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            buf.drain(..take);
            sent_payload += take;
            forwarded = forwarded.saturating_add(take);
        }
        while sent_payload < chunk_len {
            let want = (chunk_len - sent_payload).min(tmp.len());
            let n = timeout(idle_timeout, reader.read(&mut tmp[..want]))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            timeout(idle_timeout, writer.write_all(&tmp[..n]))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            sent_payload += n;
            forwarded = forwarded.saturating_add(n);
        }

        while buf.len() < 2 {
            let need_crlf = 2 - buf.len();
            let n = timeout(idle_timeout, reader.read(&mut tmp[..need_crlf]))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[..2] != b"\r\n" {
            return Err(());
        }
        timeout(idle_timeout, writer.write_all(b"\r\n"))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        timeout(idle_timeout, writer.flush())
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        forwarded = forwarded.saturating_add(2);
        buf.drain(..2);
    }
}

async fn try_buffer_for_cache(
    upstream: &mut UpstreamStream,
    leftover: &[u8],
    idle_timeout: Duration,
) -> Result<CacheBufferOutcome, ()> {
    if leftover.len() > MAX_CACHE_ENTRY_BYTES {
        return Ok(CacheBufferOutcome::Overflow(leftover.to_vec()));
    }
    let mut body = Vec::with_capacity(leftover.len().min(64 * 1024));
    body.extend_from_slice(leftover);
    let mut chunk = [0u8; 8192];
    loop {
        let n = timeout(idle_timeout, upstream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Ok(CacheBufferOutcome::Complete(body));
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > MAX_CACHE_ENTRY_BYTES {
            return Ok(CacheBufferOutcome::Overflow(body));
        }
    }
}

#[allow(dead_code, clippy::too_many_arguments)]
async fn write_cached_response<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    state: &EdgeProxyState,
    host: &str,
    metric_host: &str,
    is_platform: bool,
    method: &str,
    hit: crate::cache::CachedResponse,
    rewrites: &HeaderRewrites,
    cache_tag: &str,
) -> Result<(), ()> {
    write_cached_response_with_keep_alive(
        client,
        state,
        host,
        metric_host,
        is_platform,
        method,
        hit,
        rewrites,
        cache_tag,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_cached_response_with_keep_alive<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    state: &EdgeProxyState,
    host: &str,
    metric_host: &str,
    is_platform: bool,
    method: &str,
    hit: crate::cache::CachedResponse,
    rewrites: &HeaderRewrites,
    cache_tag: &str,
    keep_alive: bool,
) -> Result<(), ()> {
    let body = if method == "HEAD" {
        &[][..]
    } else {
        &hit.body[..]
    };
    write_proxied_head_and_body_with_keep_alive(
        client,
        state,
        host,
        metric_host,
        is_platform,
        hit.status,
        &hit.reason,
        &hit.headers,
        &rewrites.response,
        Some(cache_tag),
        body,
        keep_alive,
    )
    .await
}

async fn write_origin_error_response<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    state: &EdgeProxyState,
    origin: &OriginEntry,
    status: u16,
    default_body: &[u8],
    retry_after_secs: Option<u64>,
) -> Result<(), ()> {
    let (content_type, body): (&str, &[u8]) = match origin.custom_error_pages.get(&status.to_string()) {
        Some(html) if !html.is_empty() => ("text/html; charset=utf-8", html.as_bytes()),
        _ => ("text/plain", default_body),
    };
    state
        .metrics
        .record_host_response(&origin.host, status, body.len());
    let reason = default_reason(status);
    let retry_hdr = match retry_after_secs {
        Some(s) => format!("Retry-After: {s}\r\n"),
        None => String::new(),
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n{retry_hdr}Content-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client.write_all(resp.as_bytes()).await.map_err(|_| ())?;
    client.write_all(body).await.map_err(|_| ())?;
    client.flush().await.map_err(|_| ())
}

#[allow(dead_code, clippy::too_many_arguments)]
async fn write_proxied_head_and_body<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    state: &EdgeProxyState,
    host: &str,
    metric_host: &str,
    is_platform: bool,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    response_rewrites: &[(String, String)],
    cache_tag: Option<&str>,
    body: &[u8],
) -> Result<(), ()> {
    write_proxied_head_and_body_with_keep_alive(
        client,
        state,
        host,
        metric_host,
        is_platform,
        status,
        reason,
        headers,
        response_rewrites,
        cache_tag,
        body,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_proxied_head_and_body_with_keep_alive<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    state: &EdgeProxyState,
    host: &str,
    metric_host: &str,
    is_platform: bool,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    response_rewrites: &[(String, String)],
    cache_tag: Option<&str>,
    body: &[u8],
    keep_alive: bool,
) -> Result<(), ()> {
    let head = build_response_head_bytes(
        status,
        reason,
        headers,
        response_rewrites,
        cache_tag,
        keep_alive,
        state.is_h3_allowed_for_host(host),
        Some(body.len()),
    );
    client.write_all(&head).await.map_err(|_| ())?;
    if !body.is_empty() {
        timeout(state.stream_idle_timeout, client.write_all(body))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
    }
    state
        .metrics
        .record_host_response(metric_host, status, body.len());
    if !is_platform {
        state
            .metrics
            .record_host_forwarded_bytes(metric_host, body.len() as u64);
    }
    client.flush().await.map_err(|_| ())
}

#[allow(clippy::too_many_arguments)]
fn build_response_head_bytes(
    status: u16,
    reason: &str,
    resp_headers: &[(String, String)],
    response_rewrites: &[(String, String)],
    cache_tag: Option<&str>,
    keep_alive: bool,
    h3_enabled: bool,
    explicit_content_length: Option<usize>,
) -> Vec<u8> {
    let mut head_bytes = Vec::with_capacity(1024);
    head_bytes.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
    let conn_nominated = connection_nominated_headers(resp_headers);
    let mut emitted_cl = false;
    for (k, v) in resp_headers {
        let lower = k.to_ascii_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&lower.as_str())
            || conn_nominated.iter().any(|h| h == &lower)
            || k.contains(['\r', '\n'])
            || v.contains(['\r', '\n'])
            || (lower == "x-elektrine-cache" && cache_tag.is_some())
            || (!h3_enabled && lower == "alt-svc")
            || response_rewrites.iter().any(|(rk, _)| rk == &lower)
        {
            continue;
        }
        if explicit_content_length.is_some()
            && (lower == "content-length" || lower == "transfer-encoding")
        {
            continue;
        }
        if lower == "content-length" {
            if emitted_cl {
                continue;
            }
            emitted_cl = true;
        }
        head_bytes.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    for (k, v) in response_rewrites {
        if explicit_content_length.is_some()
            && (k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding"))
        {
            continue;
        }
        if k.eq_ignore_ascii_case("content-length") {
            if emitted_cl {
                continue;
            }
            emitted_cl = true;
        }
        head_bytes.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if let Some(cl) = explicit_content_length {
        head_bytes.extend_from_slice(format!("Content-Length: {cl}\r\n").as_bytes());
    }
    if let Some(tag) = cache_tag {
        head_bytes.extend_from_slice(format!("X-Elektrine-Cache: {tag}\r\n").as_bytes());
        if tag == "STALE" {
            head_bytes.extend_from_slice(b"Warning: 110 - \"Response is Stale\"\r\n");
        }
    }
    let has_alt_svc = (h3_enabled
        && resp_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("alt-svc")))
        || response_rewrites
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("alt-svc"));
    if !has_alt_svc {
        if h3_enabled {
            head_bytes.extend_from_slice(b"Alt-Svc: h3=\":443\"; ma=86400\r\n");
        } else {
            head_bytes.extend_from_slice(b"Alt-Svc: clear\r\n");
        }
    }
    if keep_alive {
        head_bytes.extend_from_slice(
            b"Connection: keep-alive\r\nKeep-Alive: timeout=30, max=200\r\n\r\n",
        );
    } else {
        head_bytes.extend_from_slice(b"Connection: close\r\n\r\n");
    }
    head_bytes
}

fn lookup_origin_and_rules(
    origins: &SharedOriginTable,
    host: &str,
) -> Result<Option<(OriginEntry, Vec<EdgeRuleEntry>)>, ()> {
    let guard = origins.read().map_err(|_| ())?;
    let Some(mut entry) = guard.lookup(host).cloned() else {
        return Ok(None);
    };
    if entry.is_platform() || crate::config_sync::is_platform_host(host) {
        entry.origin_type = "platform".to_string();
        entry.enforce_platform_invariants();
    }
    let matching_rules: Vec<EdgeRuleEntry> = guard
        .rules()
        .iter()
        .filter(|r| r.zone_domain.is_empty() || host_in_zone(host, &r.zone_domain))
        .cloned()
        .collect();
    Ok(Some((entry, matching_rules)))
}

fn lookup_rules_for_host(origins: &SharedOriginTable, host: &str) -> Vec<EdgeRuleEntry> {
    let Ok(guard) = origins.read() else {
        return Vec::new();
    };
    guard
        .rules()
        .iter()
        .filter(|r| r.zone_domain.is_empty() || host_in_zone(host, &r.zone_domain))
        .cloned()
        .collect()
}

fn host_in_zone(host: &str, zone_domain: &str) -> bool {
    let bare = ssrf::normalize_host(host.split(':').next().unwrap_or(""));
    let zone = zone_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    !zone.is_empty() && (bare == zone || bare.ends_with(&format!(".{zone}")))
}

async fn proxy_websocket_handshake_and_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    mut upstream: UpstreamStream,
    state: &EdgeProxyState,
    metric_host: &str,
    is_platform: bool,
) -> Result<(), ()> {
    let Ok((status, reason, resp_headers, resp_leftover)) =
        read_upstream_response_head(&mut upstream, MAX_HTTP_HEAD_BYTES, UPSTREAM_HEAD_TIMEOUT)
            .await
    else {
        state.metrics.record_host_response(metric_host, 502, 12);
        return write_http_response(client, 502, "text/plain", b"Bad Gateway\n").await;
    };

    let mut head_bytes = Vec::with_capacity(512);
    head_bytes.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
    for (k, v) in &resp_headers {
        let lower = k.to_ascii_lowercase();
        let allow_hop = status == 101 && (lower == "connection" || lower == "upgrade");
        if (!HOP_BY_HOP_HEADERS.contains(&lower.as_str()) || allow_hop)
            && !k.contains(['\r', '\n'])
            && !v.contains(['\r', '\n'])
        {
            head_bytes.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
    }
    head_bytes.extend_from_slice(b"\r\n");
    client.write_all(&head_bytes).await.map_err(|_| ())?;
    if !resp_leftover.is_empty() {
        client.write_all(&resp_leftover).await.map_err(|_| ())?;
    }
    client.flush().await.map_err(|_| ())?;

    if status == 101 {
        let (up_b, down_b) =
            copy_bidirectional_with_idle_timeout(client, &mut upstream, state.stream_idle_timeout)
                .await
                .map_err(|_| ())?;
        let total = resp_leftover.len() + usize::try_from(up_b + down_b).unwrap_or(0);
        state.metrics.record_host_response(metric_host, 101, total);
        if !is_platform {
            state
                .metrics
                .record_host_forwarded_bytes(metric_host, total as u64);
        }
        Ok(())
    } else {
        state
            .metrics
            .record_host_response(metric_host, status, resp_leftover.len());
        let _ = copy_with_idle_timeout(&mut upstream, client, state.stream_idle_timeout).await;
        client.flush().await.map_err(|_| ())
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
}

enum AtomineGateVerdict {
    Pass {
        consumed_edge_auth: bool,
    },
    RlnSlashed {
        slashed_commitment_hex: String,
    },
    RlnRejected {
        reason: String,
    },
    Challenge {
        shared_secret: Option<[u8; 32]>,
        wasm_integrity_json: Option<String>,
    },
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_atomine_gate(
    state: &EdgeProxyState,
    host: &str,
    method: &str,
    path: &str,
    ua: &str,
    client_bind: &str,
    headers: &[(String, String)],
    now: u64,
    required_mode: Option<AtomineGateMode>,
    required_difficulty: u8,
) -> AtomineGateVerdict {
    let cookie_hdr = join_headers(headers, "cookie", "; ");
    let auth_hdr = first_header(headers, "authorization").unwrap_or("");
    let (shared_secret, rln_keys, wasm_integrity_json) = match state.origins.read() {
        Ok(t) => (
            t.atomine_secret().copied(),
            t.attested_rln_keys().clone(),
            t.wasm_integrity_json().map(str::to_string),
        ),
        Err(_) => (None, Default::default(), None),
    };
    let is_explicit_rln_scheme = {
        let t = auth_hdr.trim_start();
        t.len() >= 12 && t[..12].eq_ignore_ascii_case("attestedrln ")
    };
    let attested_rln_ok = if is_explicit_rln_scheme {
        match state
            .attested_rln
            .verify_authorization_header_async(
                auth_hdr.to_string(),
                host.to_string(),
                method.to_string(),
                path.to_string(),
                rln_keys,
                now,
            )
            .await
        {
            EdgeRlnOutcome::Allowed { .. } => true,
            EdgeRlnOutcome::Slashed {
                recovered_secret_hex,
                slashed_commitment_hex,
                ..
            } => {
                if let Some(cp_url) = state.control_plane_url.clone() {
                    let tls = state.tls_connector.clone();
                    let secret_hex = recovered_secret_hex;
                    let commitment_hex = slashed_commitment_hex.clone();
                    tokio::spawn(async move {
                        let host_header = cp_url
                            .split_once("://")
                            .map(|(_, r)| r.split('/').next().unwrap_or("elektrine.com"))
                            .unwrap_or("elektrine.com")
                            .to_string();
                        let payload = serde_json::json!({
                            "secret_hex": secret_hex,
                            "commitment_hex": commitment_hex,
                        });
                        let body = serde_json::to_vec(&payload).unwrap_or_default();
                        let headers = vec![(
                            "content-type".to_string(),
                            "application/json".to_string(),
                        )];
                        let _ = timeout(
                            Duration::from_secs(5),
                            forward_http(
                                &tls,
                                cp_url.trim_end_matches('/'),
                                "POST",
                                "/api/atomine/rln/slash",
                                &host_header,
                                &headers,
                                &body,
                            ),
                        )
                        .await;
                    });
                }
                return AtomineGateVerdict::RlnSlashed {
                    slashed_commitment_hex,
                };
            }
            EdgeRlnOutcome::Rejected(reason) => {
                return AtomineGateVerdict::RlnRejected {
                    reason: reason.to_string(),
                };
            }
        }
    } else {
        false
    };

    if attested_rln_ok
        || state.atomine_gate.verify_clearance_cookie_bound(
            host,
            ua,
            client_bind,
            &cookie_hdr,
            now,
            shared_secret.as_ref(),
            required_mode,
            required_difficulty,
        )
    {
        AtomineGateVerdict::Pass {
            consumed_edge_auth: attested_rln_ok,
        }
    } else {
        AtomineGateVerdict::Challenge {
            shared_secret,
            wasm_integrity_json,
        }
    }
}

fn strip_consumed_edge_auth_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, v)| {
            if !k.eq_ignore_ascii_case("authorization") {
                return true;
            }
            let trimmed = v.trim_start();
            let is_rln = trimmed.len() >= 12 && trimmed[..12].eq_ignore_ascii_case("attestedrln ");
            !is_rln
        })
        .cloned()
        .collect()
}

fn inspect_body_framing(headers: &[(String, String)]) -> Result<BodyFraming, ()> {
    let te_values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, v)| v.trim())
        .collect();
    if te_values.len() > 1 {
        return Err(());
    }
    let has_chunked = match te_values.first() {
        Some(v) if v.eq_ignore_ascii_case("chunked") => true,
        Some(_) => return Err(()),
        None => false,
    };

    let mut cl_values = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            let trimmed = v.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            cl_values.push(trimmed.parse::<usize>().map_err(|_| ())?);
        }
    }

    if has_chunked && !cl_values.is_empty() {
        return Err(());
    }
    if cl_values.len() > 1 && cl_values.windows(2).any(|w| w[0] != w[1]) {
        return Err(());
    }
    if has_chunked {
        return Ok(BodyFraming::Chunked);
    }
    match cl_values.first().copied() {
        Some(len) if len > MAX_PROXY_BODY_BYTES => Err(()),
        Some(len) if len > 0 => Ok(BodyFraming::ContentLength(len)),
        _ => Ok(BodyFraming::None),
    }
}

async fn read_framed_request_body<S: AsyncRead + Unpin>(
    client: &mut S,
    leftover: Vec<u8>,
    framing: BodyFraming,
    max_bytes: usize,
    idle_timeout: Duration,
) -> Result<Vec<u8>, u16> {
    match framing {
        BodyFraming::None => Ok(Vec::new()),
        BodyFraming::ContentLength(total_len) => {
            if total_len > max_bytes {
                return Err(413);
            }
            let mut out = Vec::with_capacity(total_len);
            let take = leftover.len().min(total_len);
            out.extend_from_slice(&leftover[..take]);
            let mut buf = [0u8; 8192];
            while out.len() < total_len {
                let want = (total_len - out.len()).min(buf.len());
                let n = timeout(idle_timeout, client.read(&mut buf[..want]))
                    .await
                    .map_err(|_| 400u16)?
                    .map_err(|_| 400u16)?;
                if n == 0 {
                    return Err(400);
                }
                out.extend_from_slice(&buf[..n]);
            }
            Ok(out)
        }
        BodyFraming::Chunked => {
            let mut buf = leftover;
            let mut out = Vec::new();
            let mut tmp = [0u8; 8192];
            loop {
                let line_end = loop {
                    if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                        break pos;
                    }
                    if buf.len() > 4096 {
                        return Err(400);
                    }
                    let n = timeout(idle_timeout, client.read(&mut tmp))
                        .await
                        .map_err(|_| 400u16)?
                        .map_err(|_| 400u16)?;
                    if n == 0 {
                        return Err(400);
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let size_line = std::str::from_utf8(&buf[..line_end]).map_err(|_| 400u16)?;
                let size_hex = size_line.split(';').next().unwrap_or("").trim();
                if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(400);
                }
                let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| 400u16)?;
                buf.drain(..line_end + 2);
                if chunk_len == 0 {
                    return Ok(out);
                }
                let next_total = out.len().checked_add(chunk_len).ok_or(413u16)?;
                if next_total > max_bytes {
                    return Err(413);
                }
                let need = chunk_len.checked_add(2).ok_or(413u16)?;
                while buf.len() < need {
                    let n = timeout(idle_timeout, client.read(&mut tmp))
                        .await
                        .map_err(|_| 400u16)?
                        .map_err(|_| 400u16)?;
                    if n == 0 {
                        return Err(400);
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                if &buf[chunk_len..need] != b"\r\n" {
                    return Err(400);
                }
                out.extend_from_slice(&buf[..chunk_len]);
                buf.drain(..need);
            }
        }
    }
}

async fn stream_request_body<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    upstream: &mut UpstreamStream,
    leftover: Vec<u8>,
    framing: BodyFraming,
    idle_timeout: Duration,
) -> Result<(), ()> {
    match framing {
        BodyFraming::None => Ok(()),
        BodyFraming::ContentLength(total_len) => {
            let mut sent = 0usize;
            if !leftover.is_empty() {
                let take = leftover.len().min(total_len);
                timeout(idle_timeout, upstream.write_all(&leftover[..take]))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                sent += take;
            }
            let mut buf = [0u8; 8192];
            while sent < total_len {
                let want = (total_len - sent).min(buf.len());
                let n = timeout(idle_timeout, client.read(&mut buf[..want]))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                if n == 0 {
                    return Err(());
                }
                timeout(idle_timeout, upstream.write_all(&buf[..n]))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                sent += n;
            }
            Ok(())
        }
        BodyFraming::Chunked => {
            let mut buf = leftover;
            let mut tmp = [0u8; 8192];
            let mut total_decoded = 0usize;

            loop {
                let line_end = loop {
                    if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                        break pos;
                    }
                    if buf.len() > 4096 {
                        return Err(());
                    }
                    let n = timeout(idle_timeout, client.read(&mut tmp))
                        .await
                        .map_err(|_| ())?
                        .map_err(|_| ())?;
                    if n == 0 {
                        return Err(());
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };

                if buf[..line_end].contains(&b'\r') || buf[..line_end].contains(&b'\n') {
            return Err(());
        }
        let size_line = std::str::from_utf8(&buf[..line_end]).map_err(|_| ())?;
                let size_hex = size_line.split(';').next().unwrap_or("").trim();
                if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(());
                }
                let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;
                total_decoded = total_decoded.checked_add(chunk_len).ok_or(())?;
                if total_decoded > MAX_PROXY_BODY_BYTES {
                    return Err(());
                }

                timeout(idle_timeout, upstream.write_all(&buf[..line_end + 2]))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                buf.drain(..line_end + 2);

                if chunk_len == 0 {
                    loop {
                        if buf.starts_with(b"\r\n") {
                            timeout(idle_timeout, upstream.write_all(b"\r\n"))
                                .await
                                .map_err(|_| ())?
                                .map_err(|_| ())?;
                            return Ok(());
                        }
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            timeout(idle_timeout, upstream.write_all(&buf[..pos + 4]))
                                .await
                                .map_err(|_| ())?
                                .map_err(|_| ())?;
                            return Ok(());
                        }
                        if buf.len() > 16 * 1024 {
                            return Err(());
                        }
                        let n = timeout(idle_timeout, client.read(&mut tmp))
                            .await
                            .map_err(|_| ())?
                            .map_err(|_| ())?;
                        if n == 0 {
                            return Err(());
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                }

                let mut sent_payload = 0usize;
                if !buf.is_empty() {
                    let take = buf.len().min(chunk_len);
                    timeout(idle_timeout, upstream.write_all(&buf[..take]))
                        .await
                        .map_err(|_| ())?
                        .map_err(|_| ())?;
                    buf.drain(..take);
                    sent_payload += take;
                }
                while sent_payload < chunk_len {
                    let want = (chunk_len - sent_payload).min(tmp.len());
                    let n = timeout(idle_timeout, client.read(&mut tmp[..want]))
                        .await
                        .map_err(|_| ())?
                        .map_err(|_| ())?;
                    if n == 0 {
                        return Err(());
                    }
                    timeout(idle_timeout, upstream.write_all(&tmp[..n]))
                        .await
                        .map_err(|_| ())?
                        .map_err(|_| ())?;
                    sent_payload += n;
                }

                // Strictly validate trailing `\r\n` after chunk payload.
                while buf.len() < 2 {
                    let need_crlf = 2 - buf.len();
                    let n = timeout(idle_timeout, client.read(&mut tmp[..need_crlf]))
                        .await
                        .map_err(|_| ())?
                        .map_err(|_| ())?;
                    if n == 0 {
                        return Err(());
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                if &buf[..2] != b"\r\n" {
                    return Err(());
                }
                timeout(idle_timeout, upstream.write_all(b"\r\n"))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                buf.drain(..2);
            }
        }
    }
}

fn resolve_source_token(
    peer_ip: IpAddr,
    headers: &[(String, String)],
    state: &EdgeProxyState,
) -> (String, bool) {
    let (tok, per_visitor, _, _) = resolve_source_and_peer_info(peer_ip, headers, state);
    (tok, per_visitor)
}

fn resolve_source_and_peer_info(
    peer_ip: IpAddr,
    headers: &[(String, String)],
    state: &EdgeProxyState,
) -> (String, bool, PeerClassification, IpAddr) {
    if peer_ip.is_loopback() {
        if let Some(port_raw) = first_header(headers, EDGE_LOCAL_PORT_HEADER)
            && let Ok(local_port) = port_raw.trim().parse::<u16>()
        {
            let info = match first_header(headers, EDGE_LOCAL_PROTO_HEADER)
                .and_then(ConnProto::from_header_value)
            {
                Some(proto) => state.conn_sources.lookup_info_proto(proto, local_port),
                None => state.conn_sources.lookup_info(local_port),
            };
            if let Some(info) = info {
                let intel = info
                    .peer_intel
                    .unwrap_or_else(|| state.edge_intel.classify(Some(peer_ip)));
                let effective_ip = intel.ip.unwrap_or(peer_ip);
                return (info.source_token, true, intel, effective_ip);
            }
        }
        // Never sign and forward hash(127.0.0.1) as a shared visitor source
        // token when the loopback connection is missing from ConnSourceMap.
        return (
            state.source_hasher.hash_ip(peer_ip),
            false,
            state.edge_intel.classify(Some(peer_ip)),
            peer_ip,
        );
    }
    (
        state.source_hasher.hash_ip(peer_ip),
        true,
        state.edge_intel.classify(Some(peer_ip)),
        peer_ip,
    )
}

fn atomine_client_binding(
    peer_ip: IpAddr,
    effective_peer_ip: IpAddr,
    source_token: &str,
) -> String {
    let eff = canonical_ip(effective_peer_ip);
    if !eff.is_loopback() {
        match eff {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                return format!("v4:{a}.{b}.{c}.0/24");
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                return format!(
                    "v6:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}::/64",
                    o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]
                );
            }
        }
    }
    if !source_token.is_empty() {
        format!("src:{source_token}")
    } else {
        format!("ip:{}", canonical_ip(peer_ip))
    }
}

/// H-22: Fails closed whenever a URL path contains raw or percent-encoded
/// dot-segments, backslashes, double slashes, or NUL/control bytes so
/// unnormalized traversal paths can never claim an Atomine PoW or rate-limit
/// exemption.
fn has_unnormalized_or_tricky_path(bare: &str) -> bool {
    if bare.is_empty() || !bare.starts_with('/') {
        return true;
    }
    if bare
        .bytes()
        .any(|b| b == 0 || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return true;
    }
    if bare.contains("//")
        || bare.contains("/./")
        || bare.ends_with("/.")
        || bare == "/."
        || bare.contains("..")
    {
        return true;
    }
    let lower = bare.to_ascii_lowercase();
    lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
}

fn path_matches_exempt_prefix(bare: &str, prefix: &str) -> bool {
    if prefix.is_empty() || !prefix.starts_with('/') || prefix == "/" {
        return false;
    }
    if prefix.ends_with('/') {
        bare.starts_with(prefix)
    } else {
        bare == prefix || bare.starts_with(&format!("{prefix}/"))
    }
}

fn is_static_or_edge_plumbing_path(path_with_query: &str) -> bool {
    let bare = path_with_query.split('?').next().unwrap_or("/");
    if has_unnormalized_or_tricky_path(bare) {
        return false;
    }
    EXEMPT_RATE_LIMIT_SKIP_PREFIXES
        .iter()
        .any(|p| path_matches_exempt_prefix(bare, p))
}


fn is_atomine_exempt_for_origin(
    origin: &OriginEntry,
    method: &str,
    path_with_query: &str,
    headers: &[(String, String)],
    bypass_by_rule: bool,
) -> bool {
    let bare = path_with_query.split('?').next().unwrap_or("/");
    if has_unnormalized_or_tricky_path(bare) {
        return false;
    }
    if bypass_by_rule {
        return true;
    }
    if UNIVERSAL_ATOMINE_EXEMPT_PATHS.contains(&bare)
        || UNIVERSAL_ATOMINE_EXEMPT_PREFIXES
            .iter()
            .any(|p| path_matches_exempt_prefix(bare, p))
    {
        return true;
    }
    if origin.atomine_exempt_paths.iter().any(|p| p == bare)
        || origin
            .atomine_exempt_prefixes
            .iter()
            .any(|p| path_matches_exempt_prefix(bare, p.as_str()))
    {
        return true;
    }

    // Platform-only protocol patterns (RSS feeds, Git Smart HTTP, RFC 8058 unsubscribe)
    // and backwards-compatible fallback list when ConfigBundle omits explicit lists.
    if origin.origin_type == "platform" {
        if origin.atomine_exempt_paths.is_empty()
            && origin.atomine_exempt_prefixes.is_empty()
            && (PLATFORM_FALLBACK_ATOMINE_EXEMPT_PATHS.contains(&bare)
                || PLATFORM_FALLBACK_ATOMINE_EXEMPT_PREFIXES
                    .iter()
                    .any(|p| path_matches_exempt_prefix(bare, p)))
        {
            return true;
        }
        if let Some(seg) = bare.strip_prefix('/')
            && !seg.contains('/')
            && seg.ends_with(".rss")
            && seg.len() > 4
        {
            return true;
        }
        if bare.ends_with("/info/refs")
            || bare.ends_with("/git-upload-pack")
            || bare.ends_with("/git-receive-pack")
            || bare.contains("/info/lfs/")
        {
            return true;
        }
        // Content-negotiated ActivityPub requests are exempted ONLY on explicit
        // ActivityPub actor, object, activity, outbox, inbox, webfinger, and
        // nodeinfo endpoints (never arbitrary GET/HEAD routes).
        if (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
            && is_activitypub_endpoint_path(bare)
            && is_activitypub_accept_header(headers)
        {
            return true;
        }
        // RFC 8058 one-click email unsubscribe (headless POST from mail providers);
        // GET /unsubscribe/:token remains a browser confirmation page.
        if method.eq_ignore_ascii_case("POST")
            && let Some(token) = bare.strip_prefix("/unsubscribe/")
            && !token.is_empty()
            && !token.contains('/')
        {
            return true;
        }
    }

    false
}

fn is_activitypub_endpoint_path(bare: &str) -> bool {
    if matches!(
        bare,
        "/inbox"
            | "/outbox"
            | "/relay"
            | "/.well-known/webfinger"
            | "/.well-known/host-meta"
            | "/.well-known/nodeinfo"
    ) {
        return true;
    }
    if bare.starts_with("/users/")
        || bare.starts_with("/actors/")
        || bare.starts_with("/objects/")
        || bare.starts_with("/activities/")
        || bare.starts_with("/contexts/")
        || bare.starts_with("/relay/")
        || bare.starts_with("/tags/")
        || bare.starts_with("/nodeinfo/")
    {
        return !bare.contains("..");
    }
    if let Some(after_at) = bare.strip_prefix("/@") {
        let handle = after_at.split('/').next().unwrap_or("");
        return !handle.is_empty()
            && handle.len() <= 128
            && !bare.contains("..")
            && handle
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    }
    false
}

fn is_activitypub_accept_header(headers: &[(String, String)]) -> bool {
    let Some(accept) = first_header(headers, "accept") else {
        return false;
    };
    let lower = accept.to_ascii_lowercase();
    if lower.contains("text/html") || lower.contains("*/*") {
        return false;
    }
    lower.contains("application/activity+json") || lower.contains("application/ld+json")
}

#[cfg(test)]
fn is_atomine_exempt(path_with_query: &str, headers: &[(String, String)]) -> bool {
    let platform = OriginEntry {
        origin_type: "platform".to_string(),
        ..OriginEntry::default()
    };
    is_atomine_exempt_for_origin(&platform, "GET", path_with_query, headers, false)
}

#[cfg(test)]
fn is_atomine_exempt_request(
    method: &str,
    path_with_query: &str,
    headers: &[(String, String)],
) -> bool {
    let platform = OriginEntry {
        origin_type: "platform".to_string(),
        ..OriginEntry::default()
    };
    is_atomine_exempt_for_origin(&platform, method, path_with_query, headers, false)
}


#[cfg(test)]
mod wave3d_security_tests {
    use super::*;
    use crate::config_sync::OriginTable;
    use crate::rules::RuleMatch;
    use elektrine_core::ohttp::{
        decapsulate_response, decode_bhttp_response, encode_bhttp_request,
        encapsulate_request_deterministic, BhttpRequest,
    };

    fn make_public_origin_state(origin_port: u16, cache_ttl: u64) -> EdgeProxyState {
        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "smuggle.example".to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("http".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_port),
            atomine_gate: false,
            ..OriginEntry::default()
        });
        if cache_ttl > 0 {
            table.insert_rule_for_test(EdgeRuleEntry {
                id: 1,
                zone_id: 1,
                zone_domain: "smuggle.example".to_string(),
                name: "cache-test".to_string(),
                priority: 1,
                match_cfg: RuleMatch::default(),
                action: serde_json::json!({"type": "cache", "ttl_seconds": cache_ttl}),
            });
        }
        EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-crit03-test", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true)
    }

    async fn run_keepalive_exchange(
        cache_ttl: u64,
        raw_upstream_resp: &'static [u8],
        req_path: &str,
    ) -> (Vec<u8>, bool, EdgeProxyState) {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let st = make_public_origin_state(origin_port, cache_ttl);

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = origin_listener.accept().await {
                let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5)).await;
                let _ = sock.write_all(raw_upstream_resp).await;
                let _ = sock.shutdown().await;
            }
        });

        let (mut client_end, server_end) = tokio::io::duplex(64 * 1024);
        let peer_ip: IpAddr = "198.51.100.42".parse().unwrap();
        let st_srv = st.clone();
        let server_task = tokio::spawn(async move {
            handle_stream_keepalive(server_end, peer_ip, st_srv).await
        });

        let req1 = format!(
            "GET {req_path} HTTP/1.1\r\nHost: smuggle.example\r\nConnection: keep-alive\r\n\r\n"
        );
        client_end.write_all(req1.as_bytes()).await.unwrap();

        let mut received = Vec::new();
        let read_res = timeout(Duration::from_secs(3), client_end.read_to_end(&mut received)).await;
        let closed_by_edge = read_res.is_ok();
        let _ = server_task.await;
        (received, closed_by_edge, st)
    }

    #[tokio::test]
    async fn crit03_chunked_with_connection_close_and_trailing_smuggled_bytes_does_not_poison_keepalive() {
        // Vector 1: Upstream sends Connection: close + Transfer-Encoding: chunked + trailing smuggled response.
        let malicious_upstream = b"HTTP/1.1 200 OK\r\n\
            Transfer-Encoding: chunked\r\n\
            Connection: close\r\n\
            Content-Type: text/plain\r\n\r\n\
            5\r\nhello\r\n0\r\n\r\n\
            HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nPOISON!";

        let (received, closed_by_edge, _) =
            run_keepalive_exchange(0, malicious_upstream, "/chunked").await;
        let text = String::from_utf8_lossy(&received);

        assert!(
            closed_by_edge,
            "edge must close downstream keep-alive socket when chunked response has trailing smuggled bytes"
        );
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n"),
            "first response should be forwarded: {text}"
        );
        assert!(
            text.contains("5\r\nhello\r\n0\r\n\r\n"),
            "chunked body up to terminal chunk should be forwarded: {text}"
        );
        assert!(
            !text.contains("POISON!"),
            "trailing smuggled bytes MUST NEVER be forwarded downstream: {text}"
        );
    }

    #[tokio::test]
    async fn crit03_rejects_te_cl_conflict_conflicting_cl_bad_te_and_connection_nominated_framing() {
        let vectors: &[(&str, &[u8])] = &[
            (
                "TE+CL conflict",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            ),
            (
                "conflicting Content-Length",
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhelloworld",
            ),
            (
                "unsupported Transfer-Encoding",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            ),
            (
                "Connection nominating transfer-encoding",
                b"HTTP/1.1 200 OK\r\nConnection: close, transfer-encoding\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            ),
            (
                "Connection nominating content-length",
                b"HTTP/1.1 200 OK\r\nConnection: Content-Length\r\nContent-Length: 5\r\n\r\nhello",
            ),
        ];

        for (label, raw) in vectors {
            let (received, closed_by_edge, _) = run_keepalive_exchange(0, raw, "/bad").await;
            let text = String::from_utf8_lossy(&received);
            assert!(
                closed_by_edge,
                "{label}: downstream connection must be closed"
            );
            assert!(
                text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
                "{label}: expected 502 Bad Gateway, got: {text}"
            );
            assert!(
                text.to_ascii_lowercase().contains("connection: close\r\n"),
                "{label}: expected Connection: close, got: {text}"
            );
        }
    }

    #[tokio::test]
    async fn crit03_cached_mismatched_content_length_rejected_and_head_strips_origin_cl_te() {
        // Vector 3a: Cacheable GET with Connection: close and excess smuggled bytes beyond Content-Length.
        let excess_cache_resp = b"HTTP/1.1 200 OK\r\n\
            Content-Length: 5\r\n\
            Cache-Control: public, max-age=60\r\n\
            Connection: close\r\n\r\n\
            helloHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON";

        let (received, closed_by_edge, state) =
            run_keepalive_exchange(60, excess_cache_resp, "/cached-excess").await;
        let text = String::from_utf8_lossy(&received);
        assert!(closed_by_edge);
        assert!(
            text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "mismatched excess Content-Length on cacheable response must return 502: {text}"
        );
        assert!(!text.contains("POISON"));
        let key1 = EdgeResponseCache::build_key_with_epoch("smuggle.example", "/cached-excess", &[], 0);
        assert!(
            state.cache.get(&key1).is_none(),
            "mismatched response must never be inserted into cache"
        );

        // Vector 3b: Cacheable GET with Connection: close and truncated body shorter than Content-Length.
        let truncated_cache_resp = b"HTTP/1.1 200 OK\r\n\
            Content-Length: 50\r\n\
            Cache-Control: public, max-age=60\r\n\
            Connection: close\r\n\r\n\
            short";

        let (received2, closed_by_edge2, state2) =
            run_keepalive_exchange(60, truncated_cache_resp, "/cached-short").await;
        let text2 = String::from_utf8_lossy(&received2);
        assert!(closed_by_edge2);
        assert!(
            text2.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "truncated Content-Length on cacheable response must return 502: {text2}"
        );
        let key2 = EdgeResponseCache::build_key_with_epoch("smuggle.example", "/cached-short", &[], 0);
        assert!(state2.cache.get(&key2).is_none());

        // Vector 3c: build_response_head_bytes with explicit_content_length strips origin CL & TE
        // and emits exactly one canonical Content-Length.
        let origin_hdrs = vec![
            ("Content-Type".to_string(), "text/plain".to_string()),
            ("Content-Length".to_string(), "999".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
        ];
        let head = build_response_head_bytes(
            200,
            "OK",
            &origin_hdrs,
            &[],
            Some("HIT"),
            true,
            false,
            Some(5),
        );
        let head_str = String::from_utf8_lossy(&head);
        assert!(head_str.contains("Content-Length: 5\r\n"), "{head_str}");
        assert!(!head_str.contains("999"), "{head_str}");
        assert!(
            !head_str.to_ascii_lowercase().contains("transfer-encoding"),
            "{head_str}"
        );
        assert_eq!(
            head_str.to_ascii_lowercase().matches("content-length:").count(),
            1
        );
    }

    #[tokio::test]
    async fn crit03_content_length_with_connection_close_and_unframed_eof_enforce_boundaries() {
        // Streaming Content-Length + Connection: close + trailing smuggled bytes:
        // Edge must copy strictly 5 bytes and close downstream (never forwarding POISON).
        let cl_smuggle = b"HTTP/1.1 200 OK\r\n\
            Content-Length: 5\r\n\
            Connection: close\r\n\r\n\
            helloHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON";
        let (received, closed_by_edge, _) =
            run_keepalive_exchange(0, cl_smuggle, "/cl-smuggle").await;
        let text = String::from_utf8_lossy(&received);
        assert!(closed_by_edge);
        assert!(text.ends_with("hello"), "expected strictly 5-byte body: {text}");
        assert!(!text.contains("POISON"));

        // Unframed EOF-delimited response (no TE, no CL): must force Connection: close before headers.
        let unframed = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\neof-body";
        let (received2, closed_by_edge2, _) =
            run_keepalive_exchange(0, unframed, "/eof").await;
        let text2 = String::from_utf8_lossy(&received2);
        assert!(closed_by_edge2);
        assert!(
            text2.to_ascii_lowercase().contains("connection: close\r\n"),
            "unframed EOF response must emit Connection: close: {text2}"
        );
        assert!(text2.ends_with("eof-body"));
    }

    #[tokio::test]
    async fn m02_rejects_internal_endpoints_over_sni_and_removes_cgnat_auth_bypass() {
        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "allowed.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("93.184.216.34".to_string()),
            ..OriginEntry::default()
        });
        let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-m02-test", 1, None));
        let state = EdgeProxyState::new(
            identity.clone(),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_site_token(Some(Zeroizing::new("ess_m02_secret".to_string())))
        .with_unfurl_config(UnfurlConfig::default().with_jitter_range_ms(0, 0));

        // 1. Over public SNI listener (negotiated_sni = Some(...)), /_edge/tls/allow,
        // /_edge/pir/sync, and direct /_edge/unfurl MUST all be rejected with 403 even
        // from loopback and even with a valid site bearer token.
        let sni_cases: &[(&str, String)] = &[
            (
                "tls/allow over SNI",
                "GET /_edge/tls/allow?domain=allowed.example HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n".to_string(),
            ),
            (
                "pir/sync over SNI with valid bearer",
                "POST /_edge/pir/sync HTTP/1.1\r\nHost: allowed.example\r\nAuthorization: Bearer ess_m02_secret\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
            ),
            (
                "direct unfurl over SNI with valid bearer",
                "POST /_edge/unfurl HTTP/1.1\r\nHost: allowed.example\r\nAuthorization: Bearer ess_m02_secret\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
            ),
        ];

        for (label, raw_req) in sni_cases {
            let (mut client_end, server_end) = tokio::io::duplex(16 * 1024);
            let st = state.clone();
            let srv = tokio::spawn(async move {
                handle_stream_keepalive_with_sni(
                    server_end,
                    "127.0.0.1".parse().unwrap(),
                    st,
                    Some("allowed.example".to_string()),
                )
                .await
            });
            client_end.write_all(raw_req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client_end.read_to_end(&mut resp).await.unwrap();
            let _ = srv.await;
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 403 "),
                "{label}: expected 403, got {text}"
            );
        }

        // 2. Unauthenticated 100.64.0.5 (WG/CGNAT) peer MUST be rejected on /_edge/pir/sync
        // and direct /_edge/unfurl (no CGNAT auth bypass).
        let cgnat_ip: IpAddr = "100.64.0.5".parse().unwrap();
        for (label, raw_req, expected_err) in [
            (
                "cgnat pir/sync without token",
                "POST /_edge/pir/sync HTTP/1.1\r\nHost: edge\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                "pir_sync_forbidden",
            ),
            (
                "cgnat direct unfurl without token",
                "POST /_edge/unfurl HTTP/1.1\r\nHost: edge\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                "unfurl_forbidden",
            ),
        ] {
            let (mut client_end, server_end) = tokio::io::duplex(16 * 1024);
            let st = state.clone();
            let srv = tokio::spawn(async move { handle_stream(server_end, cgnat_ip, st).await });
            client_end.write_all(raw_req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client_end.read_to_end(&mut resp).await.unwrap();
            let _ = srv.await;
            let parsed = parse_http_response(&resp).unwrap();
            assert_eq!(parsed.status, 403, "{label}");
            assert!(
                String::from_utf8_lossy(&parsed.body).contains(expected_err),
                "{label}: expected {expected_err}"
            );
        }

        // 3. OHTTP inner /_edge/unfurl from 100.64.0.5 without bearer token MUST return 403 unfurl_forbidden.
        let inner_req = encode_bhttp_request(&BhttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            authority: "elektrine.com".into(),
            path: "/_edge/unfurl".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: br#"{"url":"http://169.254.169.254/"}"#.to_vec(),
        })
        .unwrap();
        let (enc, ctx) =
            encapsulate_request_deterministic(&identity.ohttp_key_config, &[0x77; 32], &inner_req)
                .unwrap();
        let (outer_status, _, outer_body) =
            handle_ohttp_request(&state, cgnat_ip, &[], "src-cgnat", &enc).await;
        assert_eq!(outer_status, 200);
        let dec = decapsulate_response(&ctx, &outer_body).unwrap();
        let inner_resp = decode_bhttp_response(&dec).unwrap();
        assert_eq!(inner_resp.status, 403);
        assert!(String::from_utf8_lossy(&inner_resp.body).contains("unfurl_forbidden"));

        // 4. Valid bearer token on non-SNI /_edge/pir/sync passes auth (reaches payload validation -> 400, not 403).
        let (mut client_end, server_end) = tokio::io::duplex(16 * 1024);
        let st = state.clone();
        let srv = tokio::spawn(async move { handle_stream(server_end, cgnat_ip, st).await });
        client_end
            .write_all(
                b"POST /_edge/pir/sync HTTP/1.1\r\nHost: edge\r\nAuthorization: Bearer ess_m02_secret\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        client_end.read_to_end(&mut resp).await.unwrap();
        let _ = srv.await;
        let parsed = parse_http_response(&resp).unwrap();
        assert_eq!(parsed.status, 400);
    }
}

#[cfg(test)]
mod tests;
