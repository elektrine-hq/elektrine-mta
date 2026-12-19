use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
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
    cookie_scope, embedded_asset, parse_form_urlencoded, safe_return_to, AtomineEdgeGate,
    ATOMINE_CLEARANCE_TTL_SECS, ATOMINE_COOKIE_NAME, ATOMINE_VERIFY_PATH,
};
use crate::attest::EdgeRuntimeIdentity;
use crate::cache::{EdgeResponseCache, DEFAULT_CACHE_MAX_BYTES, MAX_CACHE_ENTRY_BYTES};
use crate::config_sync::{EdgeMetrics, OriginEntry, SharedOriginTable};
use crate::masque::{bridge_capsule_udp_stream, parse_masque_udp_path, MasqueConfig};
use crate::attested_rln::{AttestedRlnVerifier, EdgeRlnOutcome};
use crate::privacy_pass::{build_www_authenticate_header, PrivacyPassVerifier};
use crate::rules::{
    evaluate_rules, EdgeRateLimiter, EdgeRuleEntry, HeaderRewrites, RuleOutcome,
};
use crate::source_token::{
    ConnSourceMap, EdgeSourceHasher, EDGE_LOCAL_PORT_HEADER, EDGE_SOURCE_AUTH_HEADER,
    EDGE_SOURCE_HEADER,
};
use crate::ssrf;
use crate::unfurl::{self, UnfurlConfig, UnfurlRequest, MAX_UNFURL_REQ_BYTES};

const MAX_HTTP_HEAD_BYTES: usize = 32 * 1024;
const MAX_CLIENT_HTTP_HEAD_BYTES: usize = 224 * 1024;
const MAX_OHTTP_BODY_BYTES: usize = 512 * 1024;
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
const DEFAULT_UNFURL_RATE_LIMIT_PER_MIN: u64 = 30;
const DEFAULT_OHTTP_RATE_LIMIT_PER_MIN: u64 = 120;
const DEFAULT_EXEMPT_RATE_LIMIT_PER_MIN: u64 = 300;
const DEFAULT_LINK_PREVIEW_RATE_LIMIT_PER_MIN: u64 = 30;
const LINK_PREVIEW_CACHE_TTL_SECS: u64 = 300;
const MAX_LINK_PREVIEW_HTML_BYTES: usize = 512 * 1024;
const MAX_LINK_PREVIEW_IMAGE_BYTES: usize = 4 * 1024 * 1024;

/// Recognized OpenGraph / social link-preview unfurler User-Agent tokens.
/// Requests matching these on credential-less GET/HEAD receive a rate-limited,
/// cached `<head>`-only OpenGraph response (or `image/*` preview asset) behind
/// Atomine Gate without exposing full HTML bodies, scripts, APIs, or cookies.
const LINK_PREVIEW_BOT_UA_TOKENS: &[&str] = &[
    "discordbot",
    "slackbot",
    "slack-imgproxy",
    "telegrambot",
    "whatsapp",
    "facebookexternalhit",
    "facebot",
    "twitterbot",
    "bluesky",
    "cardyb",
    "mastodon/",
    "pleroma",
    "akkoma",
    "misskey",
    "sharkey",
    "iceshrimp",
    "gotosocial",
    "lemmy",
    "pixelfed",
    "peertube",
    "calckey",
    "firefish",
    "friendica",
    "fedibird",
    "synapse",
    "matrix-media-repo",
    "maubot",
    "element/",
    "linkedinbot",
    "redditbot",
    "applebot",
    "embedly",
    "iframely",
    "skypeuripreview",
    "viber",
    "line-poker",
    "kakaotalk-scrap",
    "pinterestbot",
    "snapchat",
    "vkshare",
    "quora link preview",
    "mattermost",
    "rocketchat",
    "zulip",
    "elektrine-linkpreview",
];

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
    "x-elektrine-circuit-id",
    "x-elektrine-circuit-auth",
    "x-elektrine-tls-fingerprint",
    EDGE_SOURCE_HEADER,
    EDGE_SOURCE_AUTH_HEADER,
    EDGE_LOCAL_PORT_HEADER,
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
    "/health/monarch",
    "/health/monero",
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

#[derive(Debug)]
struct NoVerifyCert {
    webpki_verifier: Arc<rustls::client::WebPkiServerVerifier>,
}

impl ServerCertVerifier for NoVerifyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.webpki_verifier
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.webpki_verifier
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki_verifier.supported_verify_schemes()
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
    pub privacy_pass: Arc<PrivacyPassVerifier>,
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
    pub source_hasher: Arc<EdgeSourceHasher>,
    pub conn_sources: Arc<ConnSourceMap>,
    pub unfurl_config: UnfurlConfig,
    tls_connector: TlsConnector,
    insecure_tls_connector: TlsConnector,
}

pub fn build_tls_connector() -> TlsConnector {
    let root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("valid TLS protocol versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();

    TlsConnector::from(Arc::new(tls_cfg))
}

pub fn build_insecure_tls_connector() -> TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let root_store = Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        root_store,
        provider.clone(),
    )
    .build()
    .expect("valid webpki verifier");

    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifyCert { webpki_verifier }))
        .with_no_client_auth();

    TlsConnector::from(Arc::new(tls_cfg))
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
            privacy_pass: Arc::new(PrivacyPassVerifier::new()),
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
            source_hasher: Arc::new(EdgeSourceHasher::generate(None)),
            conn_sources: Arc::new(ConnSourceMap::default()),
            unfurl_config: UnfurlConfig::default(),
            tls_connector: build_tls_connector(),
            insecure_tls_connector: build_insecure_tls_connector(),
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
            let _ = handle_connection(stream, peer_addr.ip(), state_cloned).await;
        });
    }
}

enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamStream::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamStream::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamStream::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamStream::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

struct ParsedHttpHead {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

async fn handle_connection(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    state: EdgeProxyState,
) -> Result<(), ()> {
    let (head, leftover) =
        read_http_head(&mut stream, MAX_CLIENT_HTTP_HEAD_BYTES, CLIENT_HEAD_TIMEOUT).await?;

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
                "ech_present": identity.ech_config_list_b64.is_some(),
                "uki_mount_status": uki_mount_status,
                "metrics": state.metrics.snapshot(),
            });
            let bytes = serde_json::to_vec(&body).unwrap_or_default();
            state.metrics.record_response(200, bytes.len());
            write_http_response(&mut stream, 200, "application/json", &bytes).await
        }
        ("GET", "/.well-known/ohttp-gateway") => {
            let identity = state.current_identity();
            let bytes = identity.ohttp_key_config_list.clone();
            state.metrics.record_response(200, bytes.len());
            write_ohttp_cors_response(
                &mut stream,
                200,
                "application/ohttp-keys",
                &bytes,
                "GET, OPTIONS",
            )
            .await
        }
        ("OPTIONS", "/.well-known/ohttp-gateway") => {
            state.metrics.record_response(204, 0);
            write_ohttp_preflight_response(&mut stream, "GET, OPTIONS").await
        }
        ("POST" | "CONNECT", p) if p.starts_with("/.well-known/masque/udp/") => {
            handle_masque_udp(&mut stream, &state, &head, leftover).await
        }
        ("GET", "/_edge/tls/allow") => {
            handle_tls_allow(&mut stream, peer_ip, &state, &head).await
        }
        ("POST", "/_edge/unfurl") => {
            handle_direct_unfurl_connection(&mut stream, peer_ip, &state, &head, leftover).await
        }
        ("OPTIONS", "/ohttp/relay") => {
            state.metrics.record_response(204, 0);
            write_ohttp_preflight_response(&mut stream, "POST, OPTIONS").await
        }
        ("POST", "/ohttp/relay") => {
            handle_ohttp_relay_connection(&mut stream, &state, &head, leftover).await
        }
        (_, "/ohttp/relay") => {
            let body =
                b"Elektrine Blind OHTTP Relay (RFC 9458): POST message/ohttp-req to this endpoint.\n";
            state.metrics.record_response(405, body.len());
            write_ohttp_cors_response(
                &mut stream,
                405,
                "text/plain",
                if head.method == "HEAD" { b"" } else { body },
                "POST, OPTIONS",
            )
            .await
        }
        ("OPTIONS", "/ohttp") => {
            state.metrics.record_response(204, 0);
            write_ohttp_preflight_response(&mut stream, "POST, OPTIONS").await
        }
        ("POST", "/ohttp") => {
            let body = read_bounded_body(&mut stream, &head.headers, leftover, MAX_OHTTP_BODY_BYTES)
                .await?;
            let (source_token, _) = resolve_source_token(peer_ip, &head.headers, &state);
            let (status, content_type, resp_body) =
                handle_ohttp_request(&state, &source_token, &body).await;
            write_ohttp_cors_response(
                &mut stream,
                status,
                content_type,
                &resp_body,
                "POST, OPTIONS",
            )
            .await
        }
        (_, "/ohttp") => {
            let body =
                b"Elektrine OHTTP Gateway (RFC 9458): POST message/ohttp-req to this endpoint.\n";
            state.metrics.record_response(405, body.len());
            write_ohttp_cors_response(
                &mut stream,
                405,
                "text/plain",
                if head.method == "HEAD" { b"" } else { body },
                "POST, OPTIONS",
            )
            .await
        }
        ("GET" | "HEAD", p) if embedded_asset(p).is_some() => {
            if let Some((content_type, bytes)) = embedded_asset(p) {
                state.metrics.record_response(200, bytes.len());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nCache-Control: public, max-age=31536000, immutable\r\nAccess-Control-Allow-Origin: *\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                stream.write_all(resp.as_bytes()).await.map_err(|_| ())?;
                if head.method != "HEAD" {
                    stream.write_all(bytes).await.map_err(|_| ())?;
                }
                stream.flush().await.map_err(|_| ())
            } else {
                Ok(())
            }
        }
        ("POST", p) if p == ATOMINE_VERIFY_PATH => {
            let body =
                read_bounded_body(&mut stream, &head.headers, leftover, MAX_FORM_BODY_BYTES).await?;
            handle_atomine_verify(&mut stream, &state, &head, &body).await
        }
        _ => proxy_http_stream(&mut stream, peer_ip, &state, &head, leftover).await,
    }
}

async fn handle_masque_udp(
    stream: &mut TcpStream,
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

struct PrefixedStream<'a> {
    prefix: Vec<u8>,
    pos: usize,
    inner: &'a mut TcpStream,
}

impl AsyncRead for PrefixedStream<'_> {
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

impl AsyncWrite for PrefixedStream<'_> {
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

fn is_wg_cgnat_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (64..=127).contains(&b)
        }
        IpAddr::V6(_) => false,
    }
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

async fn handle_tls_allow(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
) -> Result<(), ()> {
    if !is_tls_allow_permitted(peer_ip, &head.headers) {
        state.metrics.record_response(403, 9);
        return write_http_response(stream, 403, "text/plain", b"forbidden").await;
    }

    let raw_domain = extract_query_param(&head.path, "domain").unwrap_or_default();
    let domain = ssrf::normalize_host(&raw_domain);
    let allowed = !domain.is_empty()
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

async fn handle_direct_unfurl_connection(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
) -> Result<(), ()> {
    let proxied_external = is_proxied_external_request(&head.headers);
    let direct_internal = (peer_ip.is_loopback() || is_wg_cgnat_ip(peer_ip)) && !proxied_external;
    let token_authed = has_valid_site_bearer_token(&head.headers, state.site_token.as_ref());
    if !direct_internal && !token_authed {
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

async fn handle_atomine_verify(
    stream: &mut TcpStream,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    body: &[u8],
) -> Result<(), ()> {
    let host = first_header(&head.headers, "host").unwrap_or("");
    let ua = first_header(&head.headers, "user-agent").unwrap_or("");
    let form = parse_form_urlencoded(body);
    let challenge = form.get("challenge").map(String::as_str).unwrap_or("");
    let solution = form.get("solution").map(String::as_str).unwrap_or("");
    let return_to = safe_return_to(form.get("return_to").map(String::as_str).unwrap_or("/"));
    let now = AtomineEdgeGate::unix_now();

    let shared_secret = state
        .origins
        .read()
        .ok()
        .and_then(|t| t.atomine_secret().copied());

    if state.atomine_gate.verify_solution_with_key(
        host,
        ua,
        challenge,
        solution,
        now,
        shared_secret.as_ref(),
    ) {
        state
            .metrics
            .atomine_passed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.metrics.record_response(303, 0);
        let cookie_val = state.atomine_gate.issue_clearance_cookie_with_key(
            host,
            ua,
            now,
            shared_secret.as_ref(),
        );
        let set_cookie_headers = match cookie_scope(host).1 {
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
    } else {
        state
            .metrics
            .atomine_blocked
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.metrics.record_response(403, 19);
        write_http_response(stream, 403, "text/plain", b"PoW check failed.\n").await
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

/// RFC 9458 Blind OHTTP Relay (`POST /ohttp/relay`).
///
/// Validates `Content-Type: message/ohttp-req`, reads a bounded body without
/// EVER attempting to decrypt it, strips all client IP / identifying headers,
/// forwards the opaque encapsulated request bytes to `state.ohttp_gateway_url`
/// over HTTPS (`state.tls_connector`), and returns the gateway's opaque
/// `message/ohttp-res` bytes verbatim with CORS headers.
async fn handle_ohttp_relay_connection(
    stream: &mut TcpStream,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
) -> Result<(), ()> {
    let valid_ct = first_header(&head.headers, "content-type")
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("message/ohttp-req"));

    if !valid_ct {
        let err = b"Content-Type must be message/ohttp-req\n";
        state.metrics.record_response(415, err.len());
        return write_ohttp_cors_response(stream, 415, "text/plain", err, "POST, OPTIONS").await;
    }

    if let Some(cl_raw) = first_header(&head.headers, "content-length") {
        match cl_raw.trim().parse::<usize>() {
            Ok(len) if len > MAX_OHTTP_BODY_BYTES => {
                let err = b"OHTTP request body too large\n";
                state.metrics.record_response(413, err.len());
                return write_ohttp_cors_response(stream, 413, "text/plain", err, "POST, OPTIONS")
                    .await;
            }
            Ok(0) => {
                let err = b"Empty OHTTP request body\n";
                state.metrics.record_response(400, err.len());
                return write_ohttp_cors_response(stream, 400, "text/plain", err, "POST, OPTIONS")
                    .await;
            }
            Err(_) => {
                let err = b"Invalid Content-Length\n";
                state.metrics.record_response(400, err.len());
                return write_ohttp_cors_response(stream, 400, "text/plain", err, "POST, OPTIONS")
                    .await;
            }
            Ok(_) => {}
        }
    }

    let body = read_bounded_body(stream, &head.headers, leftover, MAX_OHTTP_BODY_BYTES).await?;
    if body.is_empty() {
        let err = b"Empty OHTTP request body\n";
        state.metrics.record_response(400, err.len());
        return write_ohttp_cors_response(stream, 400, "text/plain", err, "POST, OPTIONS").await;
    }

    let Ok((gateway_base, gateway_path, gateway_host)) =
        split_url_base_path(&state.ohttp_gateway_url)
    else {
        let err = b"Invalid OHTTP gateway configuration\n";
        state.metrics.record_response(502, err.len());
        return write_ohttp_cors_response(stream, 502, "text/plain", err, "POST, OPTIONS").await;
    };

    // Blind RFC 9458 relay: NEVER decrypt `body` and NEVER forward any client
    // IP, edge-source, cookie, user-agent, or identifying headers. Send only
    // minimal stateless OHTTP framing headers to the gateway.
    let forward_headers = vec![
        ("content-type".to_string(), "message/ohttp-req".to_string()),
        ("accept".to_string(), "message/ohttp-res".to_string()),
    ];

    match timeout(
        UPSTREAM_HEAD_TIMEOUT,
        forward_http(
            &state.tls_connector,
            gateway_base,
            "POST",
            gateway_path,
            gateway_host,
            &forward_headers,
            &body,
        ),
    )
    .await
    {
        Ok(Ok(resp)) => {
            let resp_ct = first_header(&resp.headers, "content-type")
                .filter(|v| !v.contains(['\r', '\n']) && !v.trim().is_empty())
                .unwrap_or(if resp.status == 200 {
                    "message/ohttp-res"
                } else {
                    "text/plain"
                });
            state.metrics.record_response(resp.status, resp.body.len());
            write_ohttp_cors_response(stream, resp.status, resp_ct, &resp.body, "POST, OPTIONS")
                .await
        }
        Ok(Err(_)) => {
            let err = b"OHTTP gateway unreachable\n";
            state.metrics.record_response(502, err.len());
            write_ohttp_cors_response(stream, 502, "text/plain", err, "POST, OPTIONS").await
        }
        Err(_) => {
            let err = b"OHTTP gateway timeout\n";
            state.metrics.record_response(504, err.len());
            write_ohttp_cors_response(stream, 504, "text/plain", err, "POST, OPTIONS").await
        }
    }
}

fn split_url_base_path(url: &str) -> Result<(&str, &str, &str), EdgeProxyError> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed.split_once("://").ok_or(EdgeProxyError)?;
    if !matches!(scheme, "https" | "http") || rest.is_empty() {
        return Err(EdgeProxyError);
    }
    let (authority, path, base) = match rest.find('/') {
        Some(idx) => {
            let auth = &rest[..idx];
            let p = &rest[idx..];
            let b = &trimmed[..scheme.len() + 3 + idx];
            (auth, p, b)
        }
        None => (rest, "/", trimmed),
    };
    if authority.is_empty() {
        return Err(EdgeProxyError);
    }
    // Validate base URL parses cleanly (host + port).
    let _ = parse_base_url(base)?;
    Ok((base, path, authority))
}

fn normalize_authority_host(authority: &str) -> String {
    let trimmed = authority.trim();
    let without_port = if trimmed.starts_with('[') {
        trimmed
            .rsplit_once("]:")
            .map(|(h, _)| h)
            .unwrap_or(trimmed)
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    without_port
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_allowed_default_ohttp_authority(inner_authority: &str, default_upstream: &str) -> bool {
    let inner_host = normalize_authority_host(inner_authority);
    if inner_host.is_empty() {
        return false;
    }
    let Ok((_, upstream_host, _)) = parse_base_url(default_upstream) else {
        return false;
    };
    let expected_host = normalize_authority_host(upstream_host);
    !expected_host.is_empty() && inner_host == expected_host
}

async fn handle_ohttp_request(
    state: &EdgeProxyState,
    source_token: &str,
    enc_req: &[u8],
) -> (u16, &'static str, Vec<u8>) {
    let now = AtomineEdgeGate::unix_now();
    if !state.rate_limiter.check_and_increment(
        RL_RULE_OHTTP,
        "_edge/ohttp",
        source_token,
        now,
        60,
        state.ohttp_rate_limit_per_min,
    ) {
        let err = b"Too Many Requests\n".to_vec();
        state.metrics.record_response(429, err.len());
        return (429, "text/plain", err);
    }

    let identity = state.current_identity();
    let Ok((bhttp_req_bytes, ctx)) = decapsulate_request(
        identity.ohttp_key_id,
        identity.ohttp_secret_key(),
        enc_req,
    ) else {
        state.metrics.record_response(400, 18);
        return (400, "text/plain", b"Invalid OHTTP req\n".to_vec());
    };

    let Ok(inner) = decode_bhttp_request(&bhttp_req_bytes) else {
        state.metrics.record_response(400, 19);
        return (400, "text/plain", b"Invalid BHTTP body\n".to_vec());
    };

    let bare_inner_path = inner.path.split('?').next().unwrap_or(inner.path.as_str());
    let inner_res = if inner.method.eq_ignore_ascii_case("POST")
        && bare_inner_path == "/ohttp/relay"
    {
        // 2-Hop Nested RFC 9458 OHTTP: Hop 1 decapsulates outer HPKE+BHTTP,
        // validates the target peer relay is in the signed `OriginTable.ohttp_relays`
        // allowlist (and != self), strips ALL headers, and forwards the opaque
        // inner `message/ohttp-req` ONLY to the peer's single-hop `/ohttp/relay`
        // endpoint (mathematically bounding relay chains to 2 hops).
        let peer_url = state
            .origins
            .read()
            .ok()
            .and_then(|table| table.lookup_ohttp_relay(&inner.authority).map(str::to_string));
        let self_host = normalize_authority_host(&identity.site_name);
        let target_host = normalize_authority_host(&inner.authority);
        let valid_ct = first_header(&inner.headers, "content-type")
            .and_then(|ct| ct.split(';').next())
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("message/ohttp-req"));

        if !valid_ct || inner.body.is_empty() || inner.body.len() > MAX_OHTTP_BODY_BYTES {
            BhttpResponse {
                status: 400,
                headers: vec![("content-type".to_string(), "text/plain".to_string())],
                body: b"Invalid nested OHTTP inner request\n".to_vec(),
            }
        } else if target_host.is_empty() || target_host == self_host {
            BhttpResponse {
                status: 403,
                headers: vec![("content-type".to_string(), "text/plain".to_string())],
                body: b"Self-relay loop forbidden\n".to_vec(),
            }
        } else if let Some(ref relay_url) = peer_url {
            match split_url_base_path(relay_url) {
                Ok((peer_base, peer_path, peer_host)) if peer_path == "/ohttp/relay" => {
                    let forward_headers = vec![
                        ("content-type".to_string(), "message/ohttp-req".to_string()),
                        ("accept".to_string(), "message/ohttp-res".to_string()),
                    ];
                    let relay_res = if !state.allow_private_origins {
                        match parse_base_url(peer_base) {
                            Ok(("https", host, port)) => {
                                timeout(
                                    UPSTREAM_HEAD_TIMEOUT,
                                    dial_public_and_forward_bhttp(
                                        state,
                                        &state.tls_connector,
                                        "https",
                                        host,
                                        port,
                                        host,
                                        "POST",
                                        peer_path,
                                        peer_host,
                                        &forward_headers,
                                        &inner.body,
                                    ),
                                )
                                .await
                            }
                            _ => Ok(Err(EdgeProxyError)),
                        }
                    } else {
                        timeout(
                            UPSTREAM_HEAD_TIMEOUT,
                            forward_http(
                                &state.tls_connector,
                                peer_base,
                                "POST",
                                peer_path,
                                peer_host,
                                &forward_headers,
                                &inner.body,
                            ),
                        )
                        .await
                    };
                    match relay_res {
                        Ok(Ok(resp)) => {
                            let resp_ct = first_header(&resp.headers, "content-type")
                                .filter(|v| !v.contains(['\r', '\n']) && !v.trim().is_empty())
                                .unwrap_or("message/ohttp-res");
                            BhttpResponse {
                                status: resp.status,
                                headers: vec![
                                    ("content-type".to_string(), resp_ct.to_string()),
                                    ("cache-control".to_string(), "no-store".to_string()),
                                ],
                                body: resp.body,
                            }
                        }
                        Ok(Err(_)) => BhttpResponse {
                            status: 502,
                            headers: vec![("content-type".to_string(), "text/plain".to_string())],
                            body: b"Next-hop OHTTP relay unreachable\n".to_vec(),
                        },
                        Err(_) => BhttpResponse {
                            status: 504,
                            headers: vec![("content-type".to_string(), "text/plain".to_string())],
                            body: b"Next-hop OHTTP relay timeout\n".to_vec(),
                        },
                    }
                }
                _ => BhttpResponse {
                    status: 502,
                    headers: vec![("content-type".to_string(), "text/plain".to_string())],
                    body: b"Invalid next-hop OHTTP relay URL\n".to_vec(),
                },
            }
        } else {
            BhttpResponse {
                status: 403,
                headers: vec![("content-type".to_string(), "text/plain".to_string())],
                body: b"Disallowed next-hop OHTTP relay\n".to_vec(),
            }
        }
    } else if inner.method.eq_ignore_ascii_case("POST")
        && bare_inner_path == "/_edge/unfurl"
    {
        if !state.rate_limiter.check_and_increment(
            RL_RULE_UNFURL,
            "_edge/unfurl",
            source_token,
            now,
            60,
            state.unfurl_rate_limit_per_min,
        ) {
            BhttpResponse {
                status: 429,
                headers: vec![
                    ("content-type".to_string(), "application/json".to_string()),
                    ("retry-after".to_string(), "60".to_string()),
                    ("cache-control".to_string(), "no-store".to_string()),
                ],
                body: br#"{"error":"rate_limited"}"#.to_vec(),
            }
        } else {
            let (status, content_type, resp_body) = handle_unfurl_request(state, &inner.body).await;
            BhttpResponse {
                status,
                headers: vec![
                    ("content-type".to_string(), content_type.to_string()),
                    ("cache-control".to_string(), "no-store".to_string()),
                ],
                body: resp_body,
            }
        }
    } else if let Ok(Some((origin, rules_snapshot))) =
        lookup_origin_and_rules(&state.origins, &inner.authority)
    {
        if origin.mode == "blind_l4" {
            BhttpResponse {
                status: 421,
                headers: vec![("content-type".to_string(), "text/plain".to_string())],
                body: b"Misdirected Request\n".to_vec(),
            }
        } else {
            let (rule_blocked, force_gate, bypass_gate) = if !rules_snapshot.is_empty() {
                match evaluate_rules(
                    &rules_snapshot,
                    &state.rate_limiter,
                    &inner.authority,
                    &inner.method,
                    &inner.path,
                    source_token,
                    now,
                ) {
                    RuleOutcome::Redirect { status, location } => (
                        Some(BhttpResponse {
                            status,
                            headers: vec![
                                ("location".to_string(), location),
                                ("cache-control".to_string(), "no-store".to_string()),
                            ],
                            body: Vec::new(),
                        }),
                        false,
                        false,
                    ),
                    RuleOutcome::Deny { status, message } => (
                        Some(BhttpResponse {
                            status,
                            headers: vec![("content-type".to_string(), "text/plain".to_string())],
                            body: message.as_bytes().to_vec(),
                        }),
                        false,
                        false,
                    ),
                    RuleOutcome::RateLimited { retry_after_secs } => (
                        Some(BhttpResponse {
                            status: 429,
                            headers: vec![
                                ("content-type".to_string(), "text/plain".to_string()),
                                ("retry-after".to_string(), retry_after_secs.to_string()),
                            ],
                            body: b"Too Many Requests\n".to_vec(),
                        }),
                        false,
                        false,
                    ),
                    RuleOutcome::Allow {
                        force_atomine_gate,
                        bypass_atomine_gate,
                        ..
                    } => (None, force_atomine_gate, bypass_atomine_gate),
                }
            } else {
                (None, false, false)
            };

            let mut consumed_edge_auth = false;
            let gate_blocked = if rule_blocked.is_none()
                && matches!(origin.origin_type.as_str(), "public" | "platform")
                && state.atomine_gate_enabled
                && (origin.atomine_gate || force_gate)
                && !is_atomine_exempt_for_origin(
                    &origin,
                    &inner.method,
                    &inner.path,
                    &inner.headers,
                    bypass_gate,
                )
            {
                let ua = first_header(&inner.headers, "user-agent").unwrap_or("");
                match evaluate_atomine_gate(state, &inner.authority, ua, &inner.headers, now) {
                    AtomineGateVerdict::Pass {
                        consumed_edge_auth: consumed,
                    } => {
                        consumed_edge_auth = consumed;
                        state
                            .metrics
                            .atomine_passed
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        None
                    }
                    AtomineGateVerdict::RlnSlashed {
                        slashed_commitment_hex,
                    } => {
                        state
                            .metrics
                            .atomine_blocked
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let body = serde_json::json!({
                            "error": "rln_slashed",
                            "slashed_commitment_hex": slashed_commitment_hex,
                        })
                        .to_string();
                        Some(BhttpResponse {
                            status: 403,
                            headers: vec![
                                ("content-type".to_string(), "application/json".to_string()),
                                ("cache-control".to_string(), "no-store".to_string()),
                            ],
                            body: body.into_bytes(),
                        })
                    }
                    AtomineGateVerdict::RlnRejected { reason } => {
                        state
                            .metrics
                            .atomine_blocked
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let body = serde_json::json!({
                            "error": "rln_rejected",
                            "reason": reason,
                        })
                        .to_string();
                        Some(BhttpResponse {
                            status: 403,
                            headers: vec![
                                ("content-type".to_string(), "application/json".to_string()),
                                ("cache-control".to_string(), "no-store".to_string()),
                            ],
                            body: body.into_bytes(),
                        })
                    }
                    AtomineGateVerdict::Challenge { pp_first_b64, .. } => {
                        state
                            .metrics
                            .atomine_blocked
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let mut hdrs = vec![
                            ("content-type".to_string(), "text/plain".to_string()),
                            ("cache-control".to_string(), "no-store".to_string()),
                        ];
                        if let Some(key_b64) = pp_first_b64.as_deref() {
                            hdrs.push((
                                "www-authenticate".to_string(),
                                build_www_authenticate_header(&inner.authority, key_b64),
                            ));
                        }
                        Some(BhttpResponse {
                            status: 403,
                            headers: hdrs,
                            body: b"Verification Failed\n".to_vec(),
                        })
                    }
                }
            } else {
                None
            };

            if let Some(blocked_resp) = rule_blocked.or(gate_blocked) {
                blocked_resp
            } else if origin.origin_type == "public" {
                let host = origin.origin_host.as_deref().unwrap_or(&origin.host);
                let scheme = origin.origin_scheme.as_deref().unwrap_or("https");
                let port = origin
                    .origin_port
                    .unwrap_or(if scheme == "http" { 80 } else { 443 });
                let forward_host = origin
                    .origin_host_header
                    .as_deref()
                    .filter(|h| !h.trim().is_empty() && !h.starts_with("*."))
                    .unwrap_or(&inner.authority);
                let sni_host = origin
                    .origin_host_header
                    .as_deref()
                    .filter(|h| {
                        h.parse::<IpAddr>().is_err() && !h.trim().is_empty() && !h.starts_with("*.")
                    })
                    .unwrap_or(host);
                let scrubbed =
                    prepare_ohttp_upstream_headers(&inner.headers, consumed_edge_auth, true);
                let tls = if origin.origin_tls_verify {
                    &state.tls_connector
                } else {
                    &state.insecure_tls_connector
                };
                match dial_public_and_forward_bhttp(
                    state,
                    tls,
                    scheme,
                    host,
                    port,
                    sni_host,
                    &inner.method,
                    &inner.path,
                    forward_host,
                    &scrubbed,
                    &inner.body,
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => BhttpResponse {
                        status: 502,
                        headers: vec![],
                        body: b"Upstream unreachable".to_vec(),
                    },
                }
            } else if let Some(ref upstream) = state.default_ohttp_upstream {
                let scrubbed =
                    prepare_ohttp_upstream_headers(&inner.headers, consumed_edge_auth, true);
                match forward_http(
                    &state.tls_connector,
                    upstream,
                    &inner.method,
                    &inner.path,
                    &inner.authority,
                    &scrubbed,
                    &inner.body,
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => BhttpResponse {
                        status: 502,
                        headers: vec![],
                        body: b"Upstream unreachable".to_vec(),
                    },
                }
            } else {
                BhttpResponse {
                    status: 502,
                    headers: vec![],
                    body: b"Missing tunnel upstream".to_vec(),
                }
            }
        }
    } else if let Some(ref upstream) = state.default_ohttp_upstream
        && is_allowed_default_ohttp_authority(&inner.authority, upstream)
    {
        let scrubbed = prepare_ohttp_upstream_headers(&inner.headers, false, true);
        match forward_http(
            &state.tls_connector,
            upstream,
            &inner.method,
            &inner.path,
            &inner.authority,
            &scrubbed,
            &inner.body,
        )
        .await
        {
            Ok(res) => res,
            Err(_) => BhttpResponse {
                status: 502,
                headers: vec![],
                body: b"Upstream unreachable".to_vec(),
            },
        }
    } else {
        BhttpResponse {
            status: 404,
            headers: vec![],
            body: b"Unknown OHTTP authority".to_vec(),
        }
    };

    let Ok(bhttp_res_raw) = encode_bhttp_response(&inner_res) else {
        state.metrics.record_response(502, 16);
        return (502, "text/plain", b"Bad inner response".to_vec());
    };
    let padded = pad_to_bucket(&bhttp_res_raw, 256);

    let mut resp_nonce = [0u8; OHTTP_RESPONSE_NONCE_LEN];
    if getrandom::fill(&mut resp_nonce).is_err() {
        state.metrics.record_response(500, 0);
        return (500, "text/plain", Vec::new());
    }
    let Ok(enc_res) = encapsulate_response_deterministic(&ctx, &resp_nonce, &padded) else {
        state.metrics.record_response(500, 0);
        return (500, "text/plain", Vec::new());
    };

    state.metrics.record_response(200, enc_res.len());
    (200, "message/ohttp-res", enc_res)
}

async fn read_bounded_upstream_response<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_bytes: usize,
    read_timeout: Duration,
) -> Result<Vec<u8>, EdgeProxyError> {
    let mut raw_resp = Vec::new();
    timeout(
        read_timeout,
        stream.take((max_bytes + 1) as u64).read_to_end(&mut raw_resp),
    )
    .await
    .map_err(|_| EdgeProxyError)?
    .map_err(|_| EdgeProxyError)?;
    if raw_resp.len() > max_bytes {
        return Err(EdgeProxyError);
    }
    Ok(raw_resp)
}

fn is_safe_http1_request_line_parts(method: &str, path: &str, host_header: &str) -> bool {
    !method.is_empty()
        && method.len() <= 16
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && !path.is_empty()
        && (path.starts_with('/') || path == "*")
        && !path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        && !host_header.is_empty()
        && !host_header
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@'))
}

fn is_hop_by_hop_or_framing_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
}

#[allow(clippy::too_many_arguments)]
async fn dial_public_and_forward_bhttp(
    state: &EdgeProxyState,
    tls: &TlsConnector,
    scheme: &str,
    host: &str,
    port: u16,
    sni_host: &str,
    method: &str,
    path: &str,
    authority: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<BhttpResponse, EdgeProxyError> {
    if !is_safe_http1_request_line_parts(method, path, authority) {
        return Err(EdgeProxyError);
    }
    let mut upstream = connect_public_upstream(state, tls, scheme, host, port, sni_host, None).await?;
    let mut req_bytes =
        format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    for (k, v) in headers {
        if !is_hop_by_hop_or_framing_header(k)
            && !k.is_empty()
            && !k.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':')
            && !v.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
        {
            req_bytes.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !body.is_empty() {
        req_bytes.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req_bytes.push_str("\r\n");

    upstream
        .write_all(req_bytes.as_bytes())
        .await
        .map_err(|_| EdgeProxyError)?;
    if !body.is_empty() {
        upstream.write_all(body).await.map_err(|_| EdgeProxyError)?;
    }
    upstream.flush().await.map_err(|_| EdgeProxyError)?;

    let raw_resp = read_bounded_upstream_response(
        &mut upstream,
        MAX_UPSTREAM_RESPONSE_BYTES,
        UPSTREAM_BHTTP_READ_TIMEOUT,
    )
    .await?;
    parse_http_response(&raw_resp).map_err(|()| EdgeProxyError)
}

async fn proxy_http_stream(
    client: &mut TcpStream,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
) -> Result<(), ()> {
    if first_header(&head.headers, "x-elektrine-edge-proxy").is_some() {
        state.metrics.record_response(508, 14);
        return write_http_response(client, 508, "text/plain", b"Loop Detected\n").await;
    }

    let host = first_header(&head.headers, "host").unwrap_or("");
    let (origin, rules_snapshot) = match lookup_origin_and_rules(&state.origins, host) {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            state.metrics.record_response(404, 15);
            return write_http_response(client, 404, "text/plain", b"Unknown host\n").await;
        }
        Err(()) => {
            state.metrics.record_response(500, 0);
            return write_http_response(client, 500, "text/plain", b"Internal Error\n").await;
        }
    };

    if origin.mode == "blind_l4" {
        state.metrics.record_response(421, 20);
        return write_http_response(client, 421, "text/plain", b"Misdirected Request\n").await;
    }
    if origin.mode == "ohttp_relay" {
        state.metrics.record_response(403, 21);
        return write_http_response(client, 403, "text/plain", b"OHTTP Relay Required\n").await;
    }

    let ua = first_header(&head.headers, "user-agent").unwrap_or("");
    let (source_token, per_visitor_source) = resolve_source_token(peer_ip, &head.headers, state);
    let now = AtomineEdgeGate::unix_now();

    // Evaluate pre-origin Edge Rules (redirects, WAF, rate limits, rewrites, cache opt-in, gate).
    let (rewrites, cache_rule, force_gate, bypass_gate) = if !rules_snapshot.is_empty() {
        match evaluate_rules(
            &rules_snapshot,
            &state.rate_limiter,
            host,
            &head.method,
            &head.path,
            &source_token,
            now,
        ) {
            RuleOutcome::Redirect { status, location } => {
                state.metrics.record_response(status, 0);
                let reason = default_reason(status);
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nLocation: {location}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                client.write_all(resp.as_bytes()).await.map_err(|_| ())?;
                return client.flush().await.map_err(|_| ());
            }
            RuleOutcome::Deny { status, message } => {
                return write_origin_error_response(
                    client,
                    state,
                    &origin,
                    status,
                    message.as_bytes(),
                    None,
                )
                .await;
            }
            RuleOutcome::RateLimited { retry_after_secs } => {
                return write_origin_error_response(
                    client,
                    state,
                    &origin,
                    429,
                    b"Too Many Requests\n",
                    Some(retry_after_secs),
                )
                .await;
            }
            RuleOutcome::Allow {
                rewrites,
                cache,
                force_atomine_gate,
                bypass_atomine_gate,
                ..
            } => (rewrites, cache, force_atomine_gate, bypass_atomine_gate),
        }
    } else {
        (HeaderRewrites::default(), None, false, false)
    };

    // Native Rust Atomine PoW gate for public and platform origins (record gate or rule gate).
    // Exemptions come from universal RFC/edge/feed paths, signed ConfigBundle per-origin
    // allowlists, or explicit `bypass_atomine` Edge Rules (customer origins never inherit
    // Elektrine platform paths). Dynamic exempt requests are bounded by a built-in edge rate cap.
    let mut consumed_edge_auth = false;
    let gate_active = matches!(origin.origin_type.as_str(), "public" | "platform")
        && state.atomine_gate_enabled
        && (origin.atomine_gate || force_gate);
    let gate_exempt = gate_active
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
            host,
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
        .await;
    }
    if gate_active
        && !gate_exempt
        && !force_gate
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
        .await;
    }
    if gate_active && !gate_exempt {
        match evaluate_atomine_gate(state, host, ua, &head.headers, now) {
            AtomineGateVerdict::Pass {
                consumed_edge_auth: consumed,
            } => {
                consumed_edge_auth = consumed;
                state
                    .metrics
                    .atomine_passed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            AtomineGateVerdict::RlnSlashed {
                slashed_commitment_hex,
            } => {
                state
                    .metrics
                    .atomine_blocked
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let resp_body = serde_json::json!({
                    "error": "rln_slashed",
                    "slashed_commitment_hex": slashed_commitment_hex,
                })
                .to_string();
                state.metrics.record_response(403, resp_body.len());
                return write_http_response(
                    client,
                    403,
                    "application/json",
                    resp_body.as_bytes(),
                )
                .await;
            }
            AtomineGateVerdict::RlnRejected { reason } => {
                state
                    .metrics
                    .atomine_blocked
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let resp_body = serde_json::json!({
                    "error": "rln_rejected",
                    "reason": reason,
                })
                .to_string();
                state.metrics.record_response(403, resp_body.len());
                return write_http_response(
                    client,
                    403,
                    "application/json",
                    resp_body.as_bytes(),
                )
                .await;
            }
            AtomineGateVerdict::Challenge {
                pp_first_b64,
                shared_secret,
                wasm_integrity_json,
            } => {
                if head.method == "GET" || head.method == "HEAD" {
                    state
                        .metrics
                        .atomine_issued
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.metrics.record_response(200, 0);
                    let chal = state.atomine_gate.issue_challenge_with_key(
                        host,
                        ua,
                        now,
                        shared_secret.as_ref(),
                    );
                    let html = state.atomine_gate.render_challenge_html_with_meta(
                        host,
                        &head.path,
                        &chal,
                        wasm_integrity_json.as_deref(),
                    );
                    let www_auth_hdr = match pp_first_b64.as_deref() {
                        Some(key_b64) => format!(
                            "WWW-Authenticate: {}\r\n",
                            build_www_authenticate_header(host, key_b64)
                        ),
                        None => String::new(),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{www_auth_hdr}Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        html.len()
                    );
                    client.write_all(resp.as_bytes()).await.map_err(|_| ())?;
                    if head.method != "HEAD" {
                        client.write_all(&html).await.map_err(|_| ())?;
                    }
                    return client.flush().await.map_err(|_| ());
                }
                state
                    .metrics
                    .atomine_blocked
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.metrics.record_response(403, 20);
                return write_http_response(client, 403, "text/plain", b"Verification Failed\n")
                    .await;
            }
        }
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
            return write_cached_response(client, state, &head.method, hit, &rewrites, "HIT").await;
        }
        Some((key, policy.ttl_seconds))
    } else {
        None
    };

    let request_framing = match inspect_body_framing(&head.headers) {
        Ok(f) => f,
        Err(()) => {
            state.metrics.record_response(400, 12);
            return write_http_response(client, 400, "text/plain", b"Bad Request\n").await;
        }
    };

    let is_ws_upgrade = is_websocket_upgrade(&head.headers);
    let forward_host = if origin.origin_type == "public" {
        origin
            .origin_host_header
            .as_deref()
            .filter(|h| !h.starts_with("*."))
            .unwrap_or(host)
    } else {
        host
    };

    let edge_source_auth = if origin.send_edge_source_token && per_visitor_source {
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

    let upstream_headers: Vec<(String, String)> = if consumed_edge_auth {
        strip_consumed_edge_auth_headers(&head.headers)
    } else {
        head.headers.clone()
    };

    let out_head = build_upstream_request_head(
        &head.method,
        &head.path,
        forward_host,
        &upstream_headers,
        &rewrites.request,
        origin.strip_client_ip,
        origin.origin_type == "public",
        is_ws_upgrade,
        edge_source_auth
            .as_ref()
            .map(|(tok, sig)| (*tok, sig.as_str())),
        origin_auth_header.as_deref(),
    );

    let can_retry_backup = origin.origin_type == "public"
        && !origin.backup_origin_urls.is_empty()
        && !is_ws_upgrade
        && matches!(head.method.as_str(), "GET" | "HEAD" | "OPTIONS")
        && request_framing == BodyFraming::None;

    let mut upstream = match connect_origin_upstream(state, &origin, host, 0).await {
        Ok(s) => s,
        Err(_) => {
            if let Some((ref key, _)) = cache_lookup_key
                && let Some(stale) = state.cache.get_stale(key)
            {
                return write_cached_response(client, state, &head.method, stale, &rewrites, "STALE")
                    .await;
            }
            return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
                .await;
        }
    };

    if upstream.write_all(out_head.as_bytes()).await.is_err() {
        if let Some((ref key, _)) = cache_lookup_key
            && let Some(stale) = state.cache.get_stale(key)
        {
            return write_cached_response(client, state, &head.method, stale, &rewrites, "STALE")
                .await;
        }
        return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
            .await;
    }

    if is_ws_upgrade {
        if !leftover.is_empty() && upstream.write_all(&leftover).await.is_err() {
            return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
                .await;
        }
        if upstream.flush().await.is_err() {
            return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
                .await;
        }
        return proxy_websocket_handshake_and_tunnel(client, upstream, state).await;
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
            .await;
    }
    if upstream.flush().await.is_err() {
        return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
            .await;
    }

    let mut upstream_head =
        read_upstream_response_head(&mut upstream, MAX_HTTP_HEAD_BYTES, UPSTREAM_HEAD_TIMEOUT)
            .await;

    // On idempotent requests, fail over to configured backup origins if primary
    // fails to respond or returns 502/503/504.
    if can_retry_backup {
        let should_failover = match &upstream_head {
            Err(_) => true,
            Ok((st, _, _, _)) => matches!(*st, 502..=504),
        };
        if should_failover {
            for backup_idx in 1..=origin.backup_origin_urls.len() {
                if let Ok(mut backup_stream) =
                    connect_origin_upstream(state, &origin, host, backup_idx).await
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
                        upstream = backup_stream;
                        upstream_head = backup_head;
                        break;
                    }
                }
            }
        }
    }

    let Ok((status, reason, resp_headers, resp_leftover)) = upstream_head else {
        if let Some((ref key, _)) = cache_lookup_key
            && let Some(stale) = state.cache.get_stale(key)
        {
            return write_cached_response(client, state, &head.method, stale, &rewrites, "STALE")
                .await;
        }
        return write_origin_error_response(client, state, &origin, 502, b"Bad Gateway\n", None)
            .await;
    };

    if matches!(status, 502..=504) {
        if let Some((ref key, _)) = cache_lookup_key
            && let Some(stale) = state.cache.get_stale(key)
        {
            return write_cached_response(client, state, &head.method, stale, &rewrites, "STALE")
                .await;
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
            .await;
        }
    }

    let bodyless = head.method == "HEAD"
        || status == 204
        || status == 304
        || (100..200).contains(&status);

    let cache_miss_hdr = cache_lookup_key.is_some();
    let mut initial_body = resp_leftover;
    if head.method == "GET"
        && let Some((ref cache_key, ttl_seconds)) = cache_lookup_key
        && !bodyless
        && EdgeResponseCache::is_cacheable_response(status, &resp_headers)
        && !resp_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    {
        let content_len_opt = first_header(&resp_headers, "content-length")
            .and_then(|v| v.trim().parse::<usize>().ok());
        if content_len_opt.is_none_or(|len| len <= MAX_CACHE_ENTRY_BYTES) {
            match try_buffer_for_cache(&mut upstream, &initial_body, state.stream_idle_timeout)
                .await?
            {
                CacheBufferOutcome::Complete(full_body) => {
                    state.cache.put_with_stale(
                        cache_key.clone(),
                        status,
                        reason.clone(),
                        resp_headers.clone(),
                        full_body.clone(),
                        ttl_seconds,
                        origin.stale_if_error_seconds,
                    );
                    return write_proxied_head_and_body(
                        client,
                        state,
                        status,
                        &reason,
                        &resp_headers,
                        &rewrites.response,
                        Some("MISS"),
                        &full_body,
                    )
                    .await;
                }
                CacheBufferOutcome::Overflow(buffered) => {
                    initial_body = buffered;
                }
            }
        }
    }

    let resp_head_bytes = build_response_head_bytes(
        status,
        &reason,
        &resp_headers,
        &rewrites.response,
        cache_miss_hdr.then_some("MISS"),
    );

    if client.write_all(&resp_head_bytes).await.is_err() {
        return Err(());
    }

    let mut forwarded_bytes = 0usize;
    if !bodyless {
        if !initial_body.is_empty() {
            forwarded_bytes = forwarded_bytes.saturating_add(initial_body.len());
            if timeout(state.stream_idle_timeout, client.write_all(&initial_body))
                .await
                .is_err()
            {
                return Err(());
            }
        }
        if let Ok(copied) =
            copy_with_idle_timeout(&mut upstream, client, state.stream_idle_timeout).await
        {
            forwarded_bytes = forwarded_bytes.saturating_add(usize::try_from(copied).unwrap_or(0));
        }
    }

    state.metrics.record_response(status, forwarded_bytes);
    client.flush().await.map_err(|_| ())
}

enum CacheBufferOutcome {
    Complete(Vec<u8>),
    Overflow(Vec<u8>),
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

async fn write_cached_response(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    method: &str,
    hit: crate::cache::CachedResponse,
    rewrites: &HeaderRewrites,
    cache_tag: &str,
) -> Result<(), ()> {
    let body = if method == "HEAD" {
        &[][..]
    } else {
        &hit.body[..]
    };
    write_proxied_head_and_body(
        client,
        state,
        hit.status,
        &hit.reason,
        &hit.headers,
        &rewrites.response,
        Some(cache_tag),
        body,
    )
    .await
}

async fn write_origin_error_response(
    client: &mut TcpStream,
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
    state.metrics.record_response(status, body.len());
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

#[allow(clippy::too_many_arguments)]
async fn write_proxied_head_and_body(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    response_rewrites: &[(String, String)],
    cache_tag: Option<&str>,
    body: &[u8],
) -> Result<(), ()> {
    let head = build_response_head_bytes(status, reason, headers, response_rewrites, cache_tag);
    client.write_all(&head).await.map_err(|_| ())?;
    if !body.is_empty() {
        timeout(state.stream_idle_timeout, client.write_all(body))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
    }
    state.metrics.record_response(status, body.len());
    client.flush().await.map_err(|_| ())
}

fn build_response_head_bytes(
    status: u16,
    reason: &str,
    resp_headers: &[(String, String)],
    response_rewrites: &[(String, String)],
    cache_tag: Option<&str>,
) -> Vec<u8> {
    let mut head_bytes = Vec::with_capacity(1024);
    head_bytes.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
    let conn_nominated = connection_nominated_headers(resp_headers);
    for (k, v) in resp_headers {
        let lower = k.to_ascii_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&lower.as_str())
            || conn_nominated.iter().any(|h| h == &lower)
            || k.contains(['\r', '\n'])
            || v.contains(['\r', '\n'])
            || (lower == "x-elektrine-cache" && cache_tag.is_some())
            || response_rewrites.iter().any(|(rk, _)| rk == &lower)
        {
            continue;
        }
        head_bytes.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    for (k, v) in response_rewrites {
        head_bytes.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if let Some(tag) = cache_tag {
        head_bytes.extend_from_slice(format!("X-Elektrine-Cache: {tag}\r\n").as_bytes());
        if tag == "STALE" {
            head_bytes.extend_from_slice(b"Warning: 110 - \"Response is Stale\"\r\n");
        }
    }
    let has_alt_svc = resp_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("alt-svc"))
        || response_rewrites
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("alt-svc"));
    if !has_alt_svc {
        head_bytes.extend_from_slice(b"Alt-Svc: h3=\":443\"; ma=86400\r\n");
    }
    head_bytes.extend_from_slice(b"Connection: close\r\n\r\n");
    head_bytes
}

fn lookup_origin_and_rules(
    origins: &SharedOriginTable,
    host: &str,
) -> Result<Option<(OriginEntry, Vec<EdgeRuleEntry>)>, ()> {
    let guard = origins.read().map_err(|_| ())?;
    let Some(entry) = guard.lookup(host).cloned() else {
        return Ok(None);
    };
    let matching_rules: Vec<EdgeRuleEntry> = guard
        .rules()
        .iter()
        .filter(|r| r.zone_domain.is_empty() || host_in_zone(host, &r.zone_domain))
        .cloned()
        .collect();
    Ok(Some((entry, matching_rules)))
}

fn host_in_zone(host: &str, zone_domain: &str) -> bool {
    let bare = ssrf::normalize_host(host.split(':').next().unwrap_or(""));
    let zone = zone_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    !zone.is_empty() && (bare == zone || bare.ends_with(&format!(".{zone}")))
}

async fn proxy_websocket_handshake_and_tunnel(
    client: &mut TcpStream,
    mut upstream: UpstreamStream,
    state: &EdgeProxyState,
) -> Result<(), ()> {
    let Ok((status, reason, resp_headers, resp_leftover)) =
        read_upstream_response_head(&mut upstream, MAX_HTTP_HEAD_BYTES, UPSTREAM_HEAD_TIMEOUT)
            .await
    else {
        state.metrics.record_response(502, 12);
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
        state.metrics.record_response(101, total);
        Ok(())
    } else {
        state.metrics.record_response(status, resp_leftover.len());
        let _ = copy_with_idle_timeout(&mut upstream, client, state.stream_idle_timeout).await;
        client.flush().await.map_err(|_| ())
    }
}

pub fn sign_origin_auth_header(
    secret: &str,
    method: &str,
    host: &str,
    path: &str,
    now_secs: u64,
) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let canonical = format!("{method}\n{host}\n{path}\n{now_secs}");
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(canonical.as_bytes());
    let hex_sig = data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
    format!("v1={now_secs}.{hex_sig}")
}

async fn connect_origin_upstream(
    state: &EdgeProxyState,
    origin: &OriginEntry,
    customer_host: &str,
    start_index: usize,
) -> Result<UpstreamStream, EdgeProxyError> {
    if origin.origin_type == "public" {
        let tls = if origin.origin_tls_verify {
            &state.tls_connector
        } else {
            &state.insecure_tls_connector
        };
        let mut candidates: Vec<(String, String, u16)> = Vec::with_capacity(1 + origin.backup_origin_urls.len());
        let primary_scheme = origin.origin_scheme.as_deref().unwrap_or("https");
        let primary_host = origin.origin_host.as_deref().unwrap_or(&origin.host);
        let primary_port = origin
            .origin_port
            .unwrap_or(if primary_scheme == "http" { 80 } else { 443 });
        candidates.push((primary_scheme.to_string(), primary_host.to_string(), primary_port));
        for backup_url in &origin.backup_origin_urls {
            if let Ok((b_scheme, b_host, b_port)) = parse_base_url(backup_url) {
                candidates.push((b_scheme.to_string(), b_host.to_string(), b_port));
            }
        }
        let spki_pin = origin.origin_tls_spki_sha256.as_deref();
        for (scheme, target_host, port) in candidates.iter().skip(start_index) {
            let sni_host = origin
                .origin_host_header
                .as_deref()
                .filter(|h| {
                    h.parse::<IpAddr>().is_err() && !h.trim().is_empty() && !h.starts_with("*.")
                })
                .unwrap_or(target_host.as_str());
            if let Ok(stream) = connect_public_upstream(
                state,
                tls,
                scheme,
                target_host,
                *port,
                sni_host,
                spki_pin,
            )
            .await
            {
                return Ok(stream);
            }
        }
        Err(EdgeProxyError)
    } else {
        let Some(ref base_url) = state.default_ohttp_upstream else {
            return Err(EdgeProxyError);
        };
        let (scheme, host, port) = parse_base_url(base_url)?;
        let tcp = timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
            .await
            .map_err(|_| EdgeProxyError)?
            .map_err(|_| EdgeProxyError)?;
        let _ = tcp.set_nodelay(true);
        if scheme == "https" {
            let sni_target = if host.parse::<IpAddr>().is_ok() {
                ssrf::normalize_host(customer_host)
            } else {
                host.to_string()
            };
            let sni = ServerName::try_from(sni_target).map_err(|_| EdgeProxyError)?;
            let tls_stream = timeout(
                UPSTREAM_CONNECT_TIMEOUT,
                state.tls_connector.connect(sni, tcp),
            )
            .await
            .map_err(|_| EdgeProxyError)?
            .map_err(|_| EdgeProxyError)?;
            Ok(UpstreamStream::Tls(Box::new(tls_stream)))
        } else {
            Ok(UpstreamStream::Plain(tcp))
        }
    }
}

async fn connect_public_upstream(
    state: &EdgeProxyState,
    tls: &TlsConnector,
    scheme: &str,
    target_host: &str,
    port: u16,
    sni_host: &str,
    expected_spki_sha256: Option<&str>,
) -> Result<UpstreamStream, EdgeProxyError> {
    let tcp = if state.allow_private_origins {
        timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((target_host, port)))
            .await
            .map_err(|_| EdgeProxyError)?
            .map_err(|_| EdgeProxyError)?
    } else {
        let blocked = state
            .origins
            .read()
            .ok()
            .map(|g| g.blocked_edge_ips().to_vec())
            .unwrap_or_default();
        let addrs: Vec<SocketAddr> = ssrf::resolve_safe_public_addrs(target_host, port, &blocked)
            .await
            .map_err(|_| EdgeProxyError)?;
        let mut connected = None;
        for addr in addrs {
            if let Ok(Ok(stream)) = timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                connected = Some(stream);
                break;
            }
        }
        connected.ok_or(EdgeProxyError)?
    };
    let _ = tcp.set_nodelay(true);

    if scheme == "https" {
        let bare_sni = ssrf::normalize_host(sni_host);
        let sni = ServerName::try_from(bare_sni).map_err(|_| EdgeProxyError)?;
        let tls_stream = timeout(UPSTREAM_CONNECT_TIMEOUT, tls.connect(sni, tcp))
            .await
            .map_err(|_| EdgeProxyError)?
            .map_err(|_| EdgeProxyError)?;
        if let Some(expected_pin) = expected_spki_sha256 {
            let leaf_spki = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .and_then(|leaf| crate::attest::spki_sha256_from_cert_der(leaf.as_ref()));
            let matched = leaf_spki.is_some_and(|got| {
                use subtle::ConstantTimeEq;
                got.len() == expected_pin.len() && bool::from(got.as_bytes().ct_eq(expected_pin.as_bytes()))
            });
            if !matched {
                return Err(EdgeProxyError);
            }
        }
        Ok(UpstreamStream::Tls(Box::new(tls_stream)))
    } else {
        if expected_spki_sha256.is_some() {
            return Err(EdgeProxyError);
        }
        Ok(UpstreamStream::Plain(tcp))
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
        pp_first_b64: Option<String>,
        shared_secret: Option<[u8; 32]>,
        wasm_integrity_json: Option<String>,
    },
}

fn evaluate_atomine_gate(
    state: &EdgeProxyState,
    host: &str,
    ua: &str,
    headers: &[(String, String)],
    now: u64,
) -> AtomineGateVerdict {
    let cookie_hdr = join_headers(headers, "cookie", "; ");
    let auth_hdr = first_header(headers, "authorization").unwrap_or("");
    let (shared_secret, pp_keys, pp_first_b64, rln_keys, wasm_integrity_json) =
        match state.origins.read() {
            Ok(t) => (
                t.atomine_secret().copied(),
                t.privacy_pass_keys().clone(),
                t.first_privacy_pass_key_b64url().map(str::to_string),
                t.attested_rln_keys().clone(),
                t.wasm_integrity_json().map(str::to_string),
            ),
            Err(_) => (None, Default::default(), None, Default::default(), None),
        };
    let privacy_pass_ok = !auth_hdr.is_empty()
        && state
            .privacy_pass
            .verify_authorization_header(auth_hdr, host, &pp_keys);
    let is_explicit_rln_scheme = {
        let t = auth_hdr.trim_start();
        t.len() >= 12 && t[..12].eq_ignore_ascii_case("attestedrln ")
    };
    let attested_rln_ok = if !privacy_pass_ok && is_explicit_rln_scheme {
        match state
            .attested_rln
            .verify_authorization_header(auth_hdr, host, &rln_keys, now)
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

    if privacy_pass_ok
        || attested_rln_ok
        || state.atomine_gate.verify_clearance_cookie_with_key(
            host,
            ua,
            &cookie_hdr,
            now,
            shared_secret.as_ref(),
        )
    {
        AtomineGateVerdict::Pass {
            consumed_edge_auth: privacy_pass_ok || attested_rln_ok,
        }
    } else {
        AtomineGateVerdict::Challenge {
            pp_first_b64,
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
            let is_pp = trimmed.len() >= 13 && trimmed[..13].eq_ignore_ascii_case("privatetoken ");
            let is_rln = trimmed.len() >= 12 && trimmed[..12].eq_ignore_ascii_case("attestedrln ");
            !(is_pp || is_rln)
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

async fn stream_request_body(
    client: &mut TcpStream,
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
    if peer_ip.is_loopback() {
        if let Some(port_raw) = first_header(headers, EDGE_LOCAL_PORT_HEADER)
            && let Ok(local_port) = port_raw.trim().parse::<u16>()
            && let Some(tok) = state.conn_sources.lookup(local_port)
        {
            return (tok, true);
        }
        // Never sign and forward hash(127.0.0.1) as a shared visitor source
        // token when the loopback connection is missing from ConnSourceMap.
        return (state.source_hasher.hash_ip(peer_ip), false);
    }
    (state.source_hasher.hash_ip(peer_ip), true)
}

fn is_static_or_edge_plumbing_path(path_with_query: &str) -> bool {
    let bare = path_with_query.split('?').next().unwrap_or("/");
    EXEMPT_RATE_LIMIT_SKIP_PREFIXES
        .iter()
        .any(|p| bare.starts_with(p))
}

fn is_link_preview_bot_request(method: &str, headers: &[(String, String)]) -> bool {
    if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")) {
        return false;
    }
    if headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("cookie")
            || k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("sec-fetch-user")
    }) {
        return false;
    }
    let Some(ua) = first_header(headers, "user-agent") else {
        return false;
    };
    let ua_lower = ua.to_ascii_lowercase();
    LINK_PREVIEW_BOT_UA_TOKENS
        .iter()
        .any(|tok| ua_lower.contains(tok))
}

#[allow(clippy::too_many_arguments)]
async fn handle_link_preview_bot_request(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    origin: &OriginEntry,
    host: &str,
    head: &ParsedHttpHead,
    rewrites: &HeaderRewrites,
    source_token: &str,
    per_visitor_source: bool,
    now: u64,
) -> Result<(), ()> {
    if !state.rate_limiter.check_and_increment(
        RL_RULE_LINK_PREVIEW_BOT,
        host,
        source_token,
        now,
        60,
        DEFAULT_LINK_PREVIEW_RATE_LIMIT_PER_MIN,
    ) {
        return write_origin_error_response(
            client,
            state,
            origin,
            429,
            b"Too Many Requests\n",
            Some(60),
        )
        .await;
    }

    let bare_host = host
        .split(':')
        .next()
        .unwrap_or(host)
        .trim()
        .to_ascii_lowercase();
    let cache_key = format!("preview|{bare_host}|e{}|{}", origin.cache_epoch, head.path);
    if state.cache_enabled
        && let Some(hit) = state.cache.get(&cache_key)
    {
        return write_cached_response(client, state, &head.method, hit, rewrites, "HIT").await;
    }

    let forward_host = if origin.origin_type == "public" {
        origin
            .origin_host_header
            .as_deref()
            .filter(|h| !h.starts_with("*."))
            .unwrap_or(host)
    } else {
        host
    };
    let edge_source_auth = if origin.send_edge_source_token && per_visitor_source {
        state
            .source_hasher
            .sign_source_token(source_token)
            .map(|sig| (source_token, sig))
    } else {
        None
    };
    let origin_auth_header = origin
        .origin_auth_secret
        .as_deref()
        .map(|sec| sign_origin_auth_header(sec, "GET", forward_host, &head.path, now));

    let mut clean_headers: Vec<(String, String)> = head
        .headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("cookie")
                && !k.eq_ignore_ascii_case("authorization")
                && !k.eq_ignore_ascii_case("accept-encoding")
        })
        .cloned()
        .collect();
    clean_headers.push(("accept-encoding".to_string(), "identity".to_string()));

    let out_head = build_upstream_request_head(
        "GET",
        &head.path,
        forward_host,
        &clean_headers,
        &rewrites.request,
        origin.strip_client_ip,
        origin.origin_type == "public",
        false,
        edge_source_auth
            .as_ref()
            .map(|(tok, sig)| (*tok, sig.as_str())),
        origin_auth_header.as_deref(),
    );

    let mut upstream = match connect_origin_upstream(state, origin, host, 0).await {
        Ok(s) => s,
        Err(_) => {
            if state.cache_enabled
                && let Some(stale) = state.cache.get_stale(&cache_key)
            {
                return write_cached_response(client, state, &head.method, stale, rewrites, "STALE")
                    .await;
            }
            return write_origin_error_response(client, state, origin, 502, b"Bad Gateway\n", None)
                .await;
        }
    };

    if upstream.write_all(out_head.as_bytes()).await.is_err() || upstream.flush().await.is_err() {
        if state.cache_enabled
            && let Some(stale) = state.cache.get_stale(&cache_key)
        {
            return write_cached_response(client, state, &head.method, stale, rewrites, "STALE")
                .await;
        }
        return write_origin_error_response(client, state, origin, 502, b"Bad Gateway\n", None)
            .await;
    }

    let mut upstream_head =
        read_upstream_response_head(&mut upstream, MAX_HTTP_HEAD_BYTES, UPSTREAM_HEAD_TIMEOUT)
            .await;

    if origin.origin_type == "public" && !origin.backup_origin_urls.is_empty() {
        let should_failover = match &upstream_head {
            Err(_) => true,
            Ok((st, _, _, _)) => matches!(*st, 502..=504),
        };
        if should_failover {
            for backup_idx in 1..=origin.backup_origin_urls.len() {
                if let Ok(mut backup_stream) =
                    connect_origin_upstream(state, origin, host, backup_idx).await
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
                        upstream = backup_stream;
                        upstream_head = backup_head;
                        break;
                    }
                }
            }
        }
    }

    let Ok((status, _reason, resp_headers, resp_leftover)) = upstream_head else {
        if state.cache_enabled
            && let Some(stale) = state.cache.get_stale(&cache_key)
        {
            return write_cached_response(client, state, &head.method, stale, rewrites, "STALE")
                .await;
        }
        return write_origin_error_response(client, state, origin, 502, b"Bad Gateway\n", None)
            .await;
    };

    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        if let Some(loc) = first_header(&resp_headers, "location")
            && !loc.is_empty()
            && !loc.contains(['\r', '\n'])
        {
            let redir_headers = vec![
                ("Location".to_string(), loc.to_string()),
                ("Cache-Control".to_string(), "public, max-age=60".to_string()),
                ("X-Elektrine-Link-Preview".to_string(), "redirect".to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ];
            return write_proxied_head_and_body(
                client,
                state,
                status,
                default_reason(status),
                &redir_headers,
                &rewrites.response,
                None,
                &[],
            )
            .await;
        }
        return write_http_response(client, 502, "text/plain", b"Bad Gateway\n").await;
    }

    if status == 404 || status == 410 {
        let msg = if status == 410 {
            b"Gone\n".as_slice()
        } else {
            b"Not Found\n".as_slice()
        };
        state.metrics.record_response(status, msg.len());
        return write_http_response(client, status, "text/plain", msg).await;
    }

    if status >= 500 {
        if state.cache_enabled
            && let Some(stale) = state.cache.get_stale(&cache_key)
        {
            return write_cached_response(client, state, &head.method, stale, rewrites, "STALE")
                .await;
        }
        return write_origin_error_response(client, state, origin, 502, b"Bad Gateway\n", None)
            .await;
    }

    if status != 200 {
        state.metrics.record_response(403, 10);
        return write_http_response(client, 403, "text/plain", b"Forbidden\n").await;
    }

    let raw_ct = first_header(&resp_headers, "content-type").unwrap_or("");
    let bare_ct = raw_ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let content_encoding = first_header(&resp_headers, "content-encoding")
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if bare_ct == "text/html" || bare_ct == "application/xhtml+xml" {
        if !content_encoding.is_empty() && content_encoding != "identity" {
            state.metrics.record_response(502, 12);
            return write_http_response(client, 502, "text/plain", b"Bad Gateway\n").await;
        }
        let body = read_bounded_preview_body(
            &mut upstream,
            &resp_headers,
            resp_leftover,
            MAX_LINK_PREVIEW_HTML_BYTES,
            true,
            state.stream_idle_timeout,
        )
        .await?;
        let html = String::from_utf8_lossy(&body);
        let stub = unfurl::build_link_preview_head_html(&html);
        let stub_bytes = stub.into_bytes();
        let preview_headers = vec![
            (
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            ),
            (
                "Cache-Control".to_string(),
                format!("public, max-age={LINK_PREVIEW_CACHE_TTL_SECS}"),
            ),
            (
                "X-Elektrine-Link-Preview".to_string(),
                "head-only".to_string(),
            ),
            ("Content-Length".to_string(), stub_bytes.len().to_string()),
        ];
        if state.cache_enabled {
            state.cache.put_with_stale(
                cache_key,
                200,
                "OK".to_string(),
                preview_headers.clone(),
                stub_bytes.clone(),
                LINK_PREVIEW_CACHE_TTL_SECS,
                origin.stale_if_error_seconds,
            );
        }
        let out_body = if head.method == "HEAD" {
            &[][..]
        } else {
            &stub_bytes[..]
        };
        return write_proxied_head_and_body(
            client,
            state,
            200,
            "OK",
            &preview_headers,
            &rewrites.response,
            state.cache_enabled.then_some("MISS"),
            out_body,
        )
        .await;
    }

    if bare_ct.starts_with("image/") {
        if !content_encoding.is_empty() && content_encoding != "identity" {
            state.metrics.record_response(502, 12);
            return write_http_response(client, 502, "text/plain", b"Bad Gateway\n").await;
        }
        let Ok(img_bytes) = read_bounded_preview_body(
            &mut upstream,
            &resp_headers,
            resp_leftover,
            MAX_LINK_PREVIEW_IMAGE_BYTES,
            false,
            state.stream_idle_timeout,
        )
        .await
        else {
            state.metrics.record_response(413, 18);
            return write_http_response(client, 413, "text/plain", b"Payload Too Large\n").await;
        };
        let img_headers = vec![
            ("Content-Type".to_string(), bare_ct),
            (
                "Cache-Control".to_string(),
                format!("public, max-age={LINK_PREVIEW_CACHE_TTL_SECS}"),
            ),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ("X-Elektrine-Link-Preview".to_string(), "image".to_string()),
            ("Content-Length".to_string(), img_bytes.len().to_string()),
        ];
        if state.cache_enabled && img_bytes.len() <= MAX_CACHE_ENTRY_BYTES {
            state.cache.put_with_stale(
                cache_key,
                200,
                "OK".to_string(),
                img_headers.clone(),
                img_bytes.clone(),
                LINK_PREVIEW_CACHE_TTL_SECS,
                origin.stale_if_error_seconds,
            );
        }
        let out_body = if head.method == "HEAD" {
            &[][..]
        } else {
            &img_bytes[..]
        };
        return write_proxied_head_and_body(
            client,
            state,
            200,
            "OK",
            &img_headers,
            &rewrites.response,
            state.cache_enabled.then_some("MISS"),
            out_body,
        )
        .await;
    }

    // Reject non-HTML/non-image bodies (JSON APIs, JS, text, etc.) so preview
    // UAs cannot be abused to scrape non-preview endpoints behind Atomine Gate.
    state.metrics.record_response(403, 10);
    write_http_response(client, 403, "text/plain", b"Forbidden\n").await
}

async fn read_bounded_preview_body(
    upstream: &mut UpstreamStream,
    resp_headers: &[(String, String)],
    leftover: Vec<u8>,
    max_bytes: usize,
    allow_truncate: bool,
    idle_timeout: Duration,
) -> Result<Vec<u8>, ()> {
    let is_chunked = resp_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    if is_chunked {
        let max_raw = max_bytes.saturating_add(64 * 1024);
        let mut raw = Vec::with_capacity(leftover.len().min(64 * 1024));
        if leftover.len() > max_raw {
            if !allow_truncate {
                return Err(());
            }
            raw.extend_from_slice(&leftover[..max_raw]);
        } else {
            raw.extend_from_slice(&leftover);
        }
        let mut buf = [0u8; 8192];
        while raw.len() < max_raw {
            if raw.windows(5).any(|w| w == b"0\r\n\r\n") {
                break;
            }
            let want = (max_raw - raw.len()).min(buf.len());
            let n = timeout(idle_timeout, upstream.read(&mut buf[..want]))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        if !allow_truncate && !raw.windows(5).any(|w| w == b"0\r\n\r\n") {
            return Err(());
        }
        let decoded = unfurl::decode_chunked_prefix(&raw, max_bytes.saturating_add(1));
        if decoded.len() > max_bytes {
            if !allow_truncate {
                return Err(());
            }
            return Ok(decoded[..max_bytes].to_vec());
        }
        return Ok(decoded);
    }

    let content_len = first_header(resp_headers, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok());
    if !allow_truncate && content_len.is_some_and(|cl| cl > max_bytes) {
        return Err(());
    }
    let cap = content_len.map(|cl| cl.min(max_bytes)).unwrap_or(max_bytes);
    let mut body = Vec::with_capacity(cap.min(64 * 1024));
    let take = leftover.len().min(cap);
    if !allow_truncate && leftover.len() > max_bytes {
        return Err(());
    }
    body.extend_from_slice(&leftover[..take]);
    let mut buf = [0u8; 8192];
    while body.len() < cap {
        let want = (cap - body.len()).min(buf.len());
        let n = timeout(idle_timeout, upstream.read(&mut buf[..want]))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    if !allow_truncate && content_len.is_none() && body.len() == max_bytes {
        let mut probe = [0u8; 1];
        if let Ok(Ok(n)) = timeout(Duration::from_millis(50), upstream.read(&mut probe)).await
            && n > 0
        {
            return Err(());
        }
    }
    Ok(body)
}

fn is_atomine_exempt_for_origin(
    origin: &OriginEntry,
    method: &str,
    path_with_query: &str,
    _headers: &[(String, String)],
    bypass_by_rule: bool,
) -> bool {
    if bypass_by_rule {
        return true;
    }
    let bare = path_with_query.split('?').next().unwrap_or("/");
    if UNIVERSAL_ATOMINE_EXEMPT_PATHS.contains(&bare)
        || UNIVERSAL_ATOMINE_EXEMPT_PREFIXES
            .iter()
            .any(|p| bare.starts_with(p))
    {
        return true;
    }
    if origin.atomine_exempt_paths.iter().any(|p| p == bare)
        || origin
            .atomine_exempt_prefixes
            .iter()
            .any(|p| bare.starts_with(p.as_str()))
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
                    .any(|p| bare.starts_with(p)))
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

fn scrub_upstream_request_headers(
    headers: &[(String, String)],
    request_rewrites: &[(String, String)],
    strip_client_ip: bool,
    strip_fingerprint_headers: bool,
    is_ws_upgrade: bool,
) -> Vec<(String, String)> {
    let conn_nominated = connection_nominated_headers(headers);
    let mut out = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        if k.is_empty()
            || k.contains(['\r', '\n'])
            || v.contains(['\r', '\n'])
            || k.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':')
            || v.bytes().any(|b| b == 0)
        {
            continue;
        }
        let lower = k.to_ascii_lowercase();
        if lower == "host"
            || lower == "connection"
            || lower == "x-forwarded-proto"
            || lower == "x-elektrine-edge-proxy"
            || lower == "x-elektrine-origin-auth"
            || UNTRUSTED_ROUTING_HEADERS.contains(&lower.as_str())
            || conn_nominated.iter().any(|h| h == &lower)
            || request_rewrites.iter().any(|(rk, _)| rk == &lower)
        {
            continue;
        }
        if strip_client_ip && IP_STRIP_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if strip_fingerprint_headers && FINGERPRINT_STRIP_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if HOP_BY_HOP_HEADERS.contains(&lower.as_str()) && !(is_ws_upgrade && lower == "upgrade") {
            continue;
        }
        out.push((k.clone(), v.clone()));
    }
    out
}

fn prepare_ohttp_upstream_headers(
    headers: &[(String, String)],
    consumed_edge_auth: bool,
    mark_edge_proxy: bool,
) -> Vec<(String, String)> {
    let filtered = if consumed_edge_auth {
        strip_consumed_edge_auth_headers(headers)
    } else {
        headers.to_vec()
    };
    let mut scrubbed =
        scrub_upstream_request_headers(&filtered, &[], true, mark_edge_proxy, false);
    scrubbed.push(("X-Forwarded-Proto".to_string(), "https".to_string()));
    if mark_edge_proxy {
        scrubbed.push(("X-Elektrine-Edge-Proxy".to_string(), "1".to_string()));
    }
    scrubbed
}

#[allow(clippy::too_many_arguments)]
fn build_upstream_request_head(
    method: &str,
    path: &str,
    forward_host: &str,
    headers: &[(String, String)],
    request_rewrites: &[(String, String)],
    strip_client_ip: bool,
    mark_edge_proxy: bool,
    is_ws_upgrade: bool,
    edge_source: Option<(&str, &str)>,
    origin_auth: Option<&str>,
) -> String {
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: {forward_host}\r\n");

    if is_ws_upgrade {
        out.push_str("Connection: Upgrade\r\n");
    } else {
        out.push_str("Connection: close\r\n");
    }

    if mark_edge_proxy {
        out.push_str("X-Elektrine-Edge-Proxy: 1\r\n");
    }
    if let Some((token, auth)) = edge_source {
        out.push_str(&format!("X-Elektrine-Edge-Source: {token}\r\n"));
        out.push_str(&format!("X-Elektrine-Edge-Source-Auth: {auth}\r\n"));
    }
    if let Some(auth_val) = origin_auth {
        out.push_str(&format!("X-Elektrine-Origin-Auth: {auth_val}\r\n"));
    }
    out.push_str("X-Forwarded-Proto: https\r\n");

    for (k, v) in scrub_upstream_request_headers(
        headers,
        request_rewrites,
        strip_client_ip,
        mark_edge_proxy,
        is_ws_upgrade,
    ) {
        out.push_str(&format!("{k}: {v}\r\n"));
    }

    for (k, v) in request_rewrites {
        out.push_str(&format!("{k}: {v}\r\n"));
    }

    out.push_str("\r\n");
    out
}

fn is_websocket_upgrade(headers: &[(String, String)]) -> bool {
    let has_conn_upgrade = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection")
            && v.to_ascii_lowercase()
                .split(',')
                .any(|part| part.trim() == "upgrade")
    });
    let has_ws_upgrade = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"));
    has_conn_upgrade && has_ws_upgrade
}

fn connection_nominated_headers(headers: &[(String, String)]) -> Vec<String> {
    let mut nominated = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for token in v.split(',') {
                let lower = token.trim().to_ascii_lowercase();
                if !lower.is_empty()
                    && !matches!(
                        lower.as_str(),
                        "close"
                            | "keep-alive"
                            | "upgrade"
                            | "content-length"
                            | "transfer-encoding"
                            | "host"
                    )
                {
                    nominated.push(lower);
                }
            }
        }
    }
    nominated
}

pub fn strip_client_ip_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            !IP_STRIP_HEADERS.contains(&lower.as_str())
        })
        .cloned()
        .collect()
}

fn parse_base_url(base_url: &str) -> Result<(&str, &str, u16), EdgeProxyError> {
    let (scheme, rest) = base_url.split_once("://").ok_or(EdgeProxyError)?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(after_bracket) = authority.strip_prefix('[')
        && let Some((ipv6, port_part)) = after_bracket.split_once(']')
    {
        let port = match port_part.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| EdgeProxyError)?,
            None => if scheme == "https" { 443 } else { 80 },
        };
        return Ok((scheme, ipv6, port));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| EdgeProxyError)?),
        None => (authority, if scheme == "https" { 443 } else { 80 }),
    };
    Ok((scheme, host, port))
}

pub async fn forward_http(
    tls: &TlsConnector,
    base_url: &str,
    method: &str,
    path: &str,
    host_header: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<BhttpResponse, EdgeProxyError> {
    forward_http_with_timeouts(
        tls,
        base_url,
        method,
        path,
        host_header,
        headers,
        body,
        UPSTREAM_CONNECT_TIMEOUT,
        UPSTREAM_HEAD_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn forward_http_with_timeouts(
    tls: &TlsConnector,
    base_url: &str,
    method: &str,
    path: &str,
    host_header: &str,
    headers: &[(String, String)],
    body: &[u8],
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<BhttpResponse, EdgeProxyError> {
    if !is_safe_http1_request_line_parts(method, path, host_header) {
        return Err(EdgeProxyError);
    }
    let (scheme, host, port) = parse_base_url(base_url)?;

    let mut req_bytes =
        format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n");
    for (k, v) in headers {
        if !is_hop_by_hop_or_framing_header(k)
            && !k.is_empty()
            && !k.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':')
            && !v.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
        {
            req_bytes.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !body.is_empty() {
        req_bytes.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req_bytes.push_str("\r\n");

    let tcp = timeout(connect_timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| EdgeProxyError)?
        .map_err(|_| EdgeProxyError)?;
    let _ = tcp.set_nodelay(true);

    let raw_resp = if scheme == "https" {
        let sni = ServerName::try_from(host.to_string()).map_err(|_| EdgeProxyError)?;
        let mut tls_stream = timeout(connect_timeout, tls.connect(sni, tcp))
            .await
            .map_err(|_| EdgeProxyError)?
            .map_err(|_| EdgeProxyError)?;
        timeout(connect_timeout, async {
            tls_stream.write_all(req_bytes.as_bytes()).await?;
            if !body.is_empty() {
                tls_stream.write_all(body).await?;
            }
            tls_stream.flush().await
        })
        .await
        .map_err(|_| EdgeProxyError)?
        .map_err(|_| EdgeProxyError)?;
        read_bounded_upstream_response(&mut tls_stream, MAX_UPSTREAM_RESPONSE_BYTES, read_timeout)
            .await?
    } else {
        let mut tcp = tcp;
        timeout(connect_timeout, async {
            tcp.write_all(req_bytes.as_bytes()).await?;
            if !body.is_empty() {
                tcp.write_all(body).await?;
            }
            tcp.flush().await
        })
        .await
        .map_err(|_| EdgeProxyError)?
        .map_err(|_| EdgeProxyError)?;
        read_bounded_upstream_response(&mut tcp, MAX_UPSTREAM_RESPONSE_BYTES, read_timeout).await?
    };

    parse_http_response(&raw_resp).map_err(|()| EdgeProxyError)
}

fn parse_http_response(raw: &[u8]) -> Result<BhttpResponse, ()> {
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers_buf);
    let httparse::Status::Complete(header_len) = resp.parse(raw).map_err(|_| ())? else {
        return Err(());
    };
    let status = resp.code.unwrap_or(502);
    let mut is_chunked = false;
    let headers: Vec<(String, String)> = resp
        .headers
        .iter()
        .filter_map(|h| {
            let lower = h.name.to_ascii_lowercase();
            let val = String::from_utf8_lossy(h.value).to_string();
            if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
                return None;
            }
            if lower == "set-cookie" {
                return None;
            }
            Some((lower, val))
        })
        .collect();

    let raw_body = &raw[header_len..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(BhttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, ()> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < raw.len() {
        let rel_end = raw[pos..].windows(2).position(|w| w == b"\r\n").ok_or(())?;
        let line_end = pos.checked_add(rel_end).ok_or(())?;
        let line = std::str::from_utf8(&raw[pos..line_end]).map_err(|_| ())?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(());
        }
        let len = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;
        pos = line_end.checked_add(2).ok_or(())?;
        if len == 0 {
            return Ok(out);
        }
        if len > MAX_UPSTREAM_RESPONSE_BYTES
            || out.len().saturating_add(len) > MAX_UPSTREAM_RESPONSE_BYTES
        {
            return Err(());
        }
        let end = pos.checked_add(len).ok_or(())?;
        let next = end.checked_add(2).ok_or(())?;
        if next > raw.len() || &raw[end..next] != b"\r\n" {
            return Err(());
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = next;
    }
    Err(())
}

fn buf_contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.iter().zip(needle_lower).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

async fn read_http_head(
    stream: &mut TcpStream,
    max_bytes: usize,
    read_timeout: Duration,
) -> Result<(ParsedHttpHead, Vec<u8>), ()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    loop {
        if let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_end = split + 4;
            let mut hdrs = [httparse::EMPTY_HEADER; 100];
            let mut req = httparse::Request::new(&mut hdrs);
            let httparse::Status::Complete(_) = req.parse(&buf[..header_end]).map_err(|_| ())?
            else {
                return Err(());
            };
            let method = req.method.ok_or(())?.to_ascii_uppercase();
            let path = req.path.ok_or(())?.to_string();
            let headers = req
                .headers
                .iter()
                .map(|h| {
                    (
                        h.name.to_string(),
                        String::from_utf8_lossy(h.value).to_string(),
                    )
                })
                .collect();
            let leftover = buf[header_end..].to_vec();
            return Ok((ParsedHttpHead { method, path, headers }, leftover));
        }

        let n = timeout(read_timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 || buf.len() + n > max_bytes {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);
        // Only permit HTTP heads larger than 32 KiB when carrying an AttestedRLN STARK token.
        if max_bytes > MAX_HTTP_HEAD_BYTES
            && buf.len() > MAX_HTTP_HEAD_BYTES
            && !buf_contains_ascii_icase(&buf[..MAX_HTTP_HEAD_BYTES], b"attestedrln ")
        {
            return Err(());
        }
    }
}

async fn read_upstream_response_head(
    stream: &mut UpstreamStream,
    max_bytes: usize,
    read_timeout: Duration,
) -> Result<(u16, String, Vec<(String, String)>, Vec<u8>), ()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    loop {
        if let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_end = split + 4;
            let mut hdrs = [httparse::EMPTY_HEADER; 100];
            let mut resp = httparse::Response::new(&mut hdrs);
            let httparse::Status::Complete(_) = resp.parse(&buf[..header_end]).map_err(|_| ())?
            else {
                return Err(());
            };
            let status = resp.code.unwrap_or(502);
            let reason = resp.reason.unwrap_or(default_reason(status)).to_string();
            let headers = resp
                .headers
                .iter()
                .map(|h| {
                    (
                        h.name.to_string(),
                        String::from_utf8_lossy(h.value).to_string(),
                    )
                })
                .collect();
            let leftover = buf[header_end..].to_vec();
            return Ok((status, reason, headers, leftover));
        }

        let n = timeout(read_timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 || buf.len() + n > max_bytes {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn read_bounded_body(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    leftover: Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, ()> {
    let content_len = first_header(headers, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > max_bytes {
        return Err(());
    }
    let mut body = leftover;
    let mut chunk = [0u8; 4096];
    while body.len() < content_len {
        let n = timeout(CLIENT_HEAD_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 || body.len() + n > max_bytes {
            return Err(());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok(body)
}

fn first_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn join_headers(headers: &[(String, String)], name: &str, sep: &str) -> String {
    let mut out = String::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(name) {
            if !out.is_empty() {
                out.push_str(sep);
            }
            out.push_str(v);
        }
    }
    out
}

fn extract_query_param(path_with_query: &str, key: &str) -> Option<String> {
    let (_, query) = path_with_query.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v.to_string());
        }
    }
    None
}

fn default_reason(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        508 => "Loop Detected",
        _ => "Bad Gateway",
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), ()> {
    let reason = default_reason(status);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.map_err(|_| ())?;
    stream.write_all(body).await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())
}

async fn write_ohttp_cors_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    allow_methods: &str,
) -> Result<(), ()> {
    let reason = default_reason(status);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: {allow_methods}\r\nAccess-Control-Allow-Headers: Content-Type\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.map_err(|_| ())?;
    stream.write_all(body).await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())
}

async fn write_ohttp_preflight_response(
    stream: &mut TcpStream,
    allow_methods: &str,
) -> Result<(), ()> {
    let head = format!(
        "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: {allow_methods}\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Max-Age: 86400\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::RwLock;

    use elektrine_core::ohttp::{
        decapsulate_response, decode_bhttp_response, encapsulate_request_deterministic,
        encode_bhttp_request, BhttpRequest,
    };
    use sha2::{Digest, Sha256};

    use crate::atomine::has_leading_zero_bits;
    use crate::config_sync::OriginTable;
    use crate::rules::RuleMatch;

    fn solve_test_pow(challenge: &str, diff: u8) -> String {
        for n in 0u64.. {
            let candidate = n.to_string();
            let digest: [u8; 32] = Sha256::digest(format!("{challenge}:{candidate}").as_bytes()).into();
            if has_leading_zero_bits(&digest, diff) {
                return candidate;
            }
        }
        unreachable!()
    }

    async fn read_raw_http_response(stream: &mut TcpStream) -> Vec<u8> {
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        raw
    }

    fn public_origin(host: &str, port: u16) -> OriginEntry {
        OriginEntry {
            host: host.to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("http".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(port),
            origin_host_header: Some(host.to_string()),
            atomine_gate: false,
            mode: "confidential_l7".to_string(),
            strip_client_ip: true,
            origin_tls_verify: true,
            send_edge_source_token: false,
            ..OriginEntry::default()
        }
    }

    #[test]
    fn strip_client_ip_headers_removes_forwarding_headers() {
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("X-Forwarded-For".to_string(), "203.0.113.9".to_string()),
            ("X-Real-IP".to_string(), "203.0.113.9".to_string()),
            ("Forwarded".to_string(), "for=203.0.113.9".to_string()),
            ("CF-Connecting-IP".to_string(), "203.0.113.9".to_string()),
            ("True-Client-IP".to_string(), "203.0.113.9".to_string()),
        ];
        let stripped = strip_client_ip_headers(&headers);
        assert_eq!(
            stripped,
            vec![("Accept".to_string(), "application/json".to_string())]
        );
    }

    #[tokio::test]
    async fn live_loopback_ohttp_gateway_forwards_without_ip_headers() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let (head, leftover) =
                read_http_head(&mut sock, 65536, Duration::from_secs(5))
                    .await
                    .unwrap();
            let _ = read_bounded_body(&mut sock, &head.headers, leftover, 65536)
                .await
                .unwrap();
            assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")));
            let _ = write_http_response(&mut sock, 200, "application/json", br#"{"secret":"ok"}"#).await;
        });

        let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-loopback", 3, None));
        let mut table_inner = OriginTable::default();
        table_inner.insert_for_test(OriginEntry {
            host: "elektrine.com".to_string(),
            origin_type: "platform".to_string(),
            origin_scheme: None,
            origin_host: None,
            origin_port: None,
            origin_host_header: Some("elektrine.com".to_string()),
            atomine_gate: false,
            mode: "confidential_l7".to_string(),
            strip_client_ip: true,
            origin_tls_verify: true,
            send_edge_source_token: false,
            ..OriginEntry::default()
        });
        let table = Arc::new(RwLock::new(table_inner));
        let metrics = Arc::new(EdgeMetrics::default());

        let state = EdgeProxyState::new(
            identity.clone(),
            table,
            metrics.clone(),
            Some(format!("http://127.0.0.1:{}", origin_addr.port())),
        )
        .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)));

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        let bhttp_req = encode_bhttp_request(&BhttpRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "elektrine.com".to_string(),
            path: "/api/kt/head".to_string(),
            headers: vec![("x-forwarded-for".to_string(), "198.51.100.5".to_string())],
            body: Vec::new(),
        })
        .unwrap();
        let eph_sk = [0x44u8; 32];
        let (enc_req, client_ctx) =
            encapsulate_request_deterministic(&identity.ohttp_key_config, &eph_sk, &bhttp_req)
                .unwrap();

        let mut client = TcpStream::connect(edge_addr).await.unwrap();
        let http_req = format!(
            "POST /ohttp HTTP/1.1\r\nHost: edge\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            enc_req.len()
        );
        client.write_all(http_req.as_bytes()).await.unwrap();
        client.write_all(&enc_req).await.unwrap();
        let raw_resp = read_raw_http_response(&mut client).await;

        let resp = parse_http_response(&raw_resp).unwrap();
        assert_eq!(resp.status, 200);
        let dec_bhttp = decapsulate_response(&client_ctx, &resp.body).unwrap();
        let inner = decode_bhttp_response(&dec_bhttp).unwrap();
        assert_eq!(inner.status, 200);
        assert_eq!(inner.body, br#"{"secret":"ok"}"#);
        assert_eq!(metrics.requests_total.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn streams_customer_website_headers_cookies_and_chunked_body() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let (head, _) =
                read_http_head(&mut sock, 65536, Duration::from_secs(5))
                    .await
                    .unwrap();
            assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")));
            assert!(head.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("x-elektrine-edge-proxy") && v == "1"));

            let payload = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/html; charset=utf-8\r\n",
                "Set-Cookie: sid=abc; HttpOnly\r\n",
                "Set-Cookie: theme=dark; Path=/\r\n",
                "Location: /welcome\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Connection: close\r\n",
                "\r\n",
                "7\r\n<h1>hi!\r\n",
                "5\r\n</h1>\r\n",
                "0\r\n\r\n"
            );
            sock.write_all(payload.as_bytes()).await.unwrap();
        });

        let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-web", 1, None));
        let mut table = OriginTable::default();
        table.insert_for_test(public_origin("site.example", origin_addr.port()));
        let state = EdgeProxyState::new(
            identity,
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        let mut client = TcpStream::connect(edge_addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: site.example\r\nX-Forwarded-For: 203.0.113.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let raw = read_raw_http_response(&mut client).await;
        let text = String::from_utf8_lossy(&raw);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(text.contains("Set-Cookie: sid=abc; HttpOnly\r\n"));
        assert!(text.contains("Set-Cookie: theme=dark; Path=/\r\n"));
        assert!(text.contains("Location: /welcome\r\n"));

        let decoded = decode_chunked_body(&raw[raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..]).unwrap();
        assert_eq!(decoded, b"<h1>hi!</h1>");
    }

    #[tokio::test]
    async fn blocks_ssrf_loops_and_gates_tls_allowlist() {
        let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-sec", 1, None));
        let mut table = OriginTable::default();
        table.insert_for_test(public_origin("ssrf.example", 8080));
        let mut blind = public_origin("blind.example", 443);
        blind.mode = "blind_l4".to_string();
        table.insert_for_test(blind);

        let state = EdgeProxyState::new(
            identity,
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_extra_tls_domains(vec!["custom.example".to_string()]);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
        c1.write_all(b"GET / HTTP/1.1\r\nHost: ssrf.example\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let r1 = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
        assert!(r1.starts_with("HTTP/1.1 502 "));

        let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
        c2.write_all(b"GET / HTTP/1.1\r\nHost: ssrf.example\r\nX-Elektrine-Edge-Proxy: 1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let r2 = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
        assert!(r2.starts_with("HTTP/1.1 508 "));

        for (domain, expected) in [
            ("ssrf.example", "200"),
            ("custom.example", "200"),
            ("blind.example", "403"),
            ("nope.example", "403"),
        ] {
            let mut c = TcpStream::connect(edge_addr).await.unwrap();
            let req = format!("GET /_edge/tls/allow?domain={domain} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            c.write_all(req.as_bytes()).await.unwrap();
            let r = String::from_utf8_lossy(&read_raw_http_response(&mut c).await).into_owned();
            assert!(r.starts_with(&format!("HTTP/1.1 {expected} ")), "domain={domain} resp={r}");
        }
    }

    #[tokio::test]
    async fn atomine_edge_gate_challenges_and_clears_after_pow() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5))
                .await
                .unwrap();
            let _ = write_http_response(&mut sock, 200, "text/plain", b"ORIGIN_CLEARED").await;
        });

        let mut gated = public_origin("protected.example", origin_addr.port());
        gated.atomine_gate = true;
        let mut table = OriginTable::default();
        table.insert_for_test(gated);

        let gate = Arc::new(AtomineEdgeGate::from_seed_for_test([0x77u8; 32], 4));
        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-pow", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true)
        .with_atomine_gate(true, gate);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
        c1.write_all(b"GET /app HTTP/1.1\r\nHost: protected.example\r\nUser-Agent: TestUA\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let html = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
        let marker = "name=\"challenge\" value=\"";
        let start = html.find(marker).expect("challenge input missing") + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        let challenge = &html[start..end];
        let solution = solve_test_pow(challenge, 4);

        let body = format!("challenge={challenge}&solution={solution}&return_to=%2Fapp");
        let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
        let post = format!(
            "POST /__atomine_edge/verify HTTP/1.1\r\nHost: protected.example\r\nUser-Agent: TestUA\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        c2.write_all(post.as_bytes()).await.unwrap();
        let verify_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
        assert!(verify_resp.starts_with("HTTP/1.1 303 "));
        let cookie_prefix = format!("Set-Cookie: {ATOMINE_COOKIE_NAME}=");
        let cstart = verify_resp.find(&cookie_prefix).unwrap() + "Set-Cookie: ".len();
        let cend = verify_resp[cstart..].find(';').unwrap() + cstart;
        let cookie_kv = &verify_resp[cstart..cend];

        let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
        let get2 = format!(
            "GET /app HTTP/1.1\r\nHost: protected.example\r\nUser-Agent: TestUA\r\nCookie: {cookie_kv}\r\nConnection: close\r\n\r\n"
        );
        c3.write_all(get2.as_bytes()).await.unwrap();
        let final_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c3).await).into_owned();
        assert!(final_resp.ends_with("ORIGIN_CLEARED"));
    }

    #[tokio::test]
    async fn enforces_edge_rules_and_ram_get_cache_hit_miss() {
        let origin_hits = Arc::new(AtomicUsize::new(0));
        let hits_cloned = origin_hits.clone();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin_listener.accept().await {
                hits_cloned.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_head(&mut sock, 4096, Duration::from_secs(5))
                    .await
                    .unwrap();
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\nContent-Length: 9\r\nConnection: close\r\n\r\nCACHEABLE";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut table = OriginTable::default();
        table.insert_for_test(public_origin("app.rules.example", origin_addr.port()));
        table.insert_rule_for_test(EdgeRuleEntry {
            id: 1,
            zone_id: 1,
            zone_domain: "rules.example".to_string(),
            name: "old-redir".to_string(),
            priority: 10,
            match_cfg: RuleMatch {
                path_prefix: Some("/old".to_string()),
                ..Default::default()
            },
            action: serde_json::json!({"type": "redirect", "status": 301, "location": "/new"}),
        });
        table.insert_rule_for_test(EdgeRuleEntry {
            id: 2,
            zone_id: 1,
            zone_domain: "rules.example".to_string(),
            name: "rewrite".to_string(),
            priority: 20,
            match_cfg: RuleMatch::default(),
            action: serde_json::json!({"type": "rewrite_headers", "response": {"x-edge-rule": "applied"}}),
        });
        table.insert_rule_for_test(EdgeRuleEntry {
            id: 3,
            zone_id: 1,
            zone_domain: "rules.example".to_string(),
            name: "cache-get".to_string(),
            priority: 30,
            match_cfg: RuleMatch::default(),
            action: serde_json::json!({"type": "cache", "ttl_seconds": 120}),
        });

        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-rules", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true)
        .with_cache(true, 4 * 1024 * 1024);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // 1. Redirect rule short-circuits before origin
        let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
        c1.write_all(b"GET /old HTTP/1.1\r\nHost: app.rules.example\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let r1 = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
        assert!(r1.starts_with("HTTP/1.1 301 "));
        assert!(r1.contains("Location: /new\r\n"));
        assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

        // 2. First GET populates cache (MISS + rewritten header)
        let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
        c2.write_all(b"GET /page HTTP/1.1\r\nHost: app.rules.example\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let r2 = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
        assert!(r2.contains("X-Elektrine-Cache: MISS\r\n"));
        assert!(r2.contains("x-edge-rule: applied\r\n"));
        assert!(r2.ends_with("CACHEABLE"));
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

        // 3. Second GET hits cache without touching origin
        let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
        c3.write_all(b"GET /page HTTP/1.1\r\nHost: app.rules.example\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let r3 = String::from_utf8_lossy(&read_raw_http_response(&mut c3).await).into_owned();
        assert!(r3.contains("X-Elektrine-Cache: HIT\r\n"));
        assert!(r3.contains("x-edge-rule: applied\r\n"));
        assert!(r3.ends_with("CACHEABLE"));
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn semaphore_rejects_excess_connections_with_503() {
        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-cap", 1, None)),
            Arc::new(RwLock::new(OriginTable::default())),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_limits(1, Duration::from_secs(5));

        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // Hold the single slot open with a silent connection that has not sent CRLFCRLF yet.
        let _holder = TcpStream::connect(edge_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Second concurrent connection immediately hits 503 Service Unavailable.
        let mut overflow = TcpStream::connect(edge_addr).await.unwrap();
        let resp = String::from_utf8_lossy(&read_raw_http_response(&mut overflow).await).into_owned();
        assert!(resp.starts_with("HTTP/1.1 503 "));
    }

    #[tokio::test]
    async fn upgrades_websocket_and_forwards_tunnel_without_loop_header() {
        let ws_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = ws_origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = ws_origin.accept().await.unwrap();
            let _ = read_http_head(&mut sock, 4096, Duration::from_secs(5))
                .await
                .unwrap();
            sock.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        let cp_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_port = cp_origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = cp_origin.accept().await.unwrap();
            let (head, _) = read_http_head(&mut sock, 4096, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-elektrine-edge-proxy")));
            assert!(head.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("host") && v == "home.example"));
            let _ = write_http_response(&mut sock, 200, "text/plain", b"TUNNEL_OK").await;
        });

        let mut table = OriginTable::default();
        table.insert_for_test(public_origin("ws.example", ws_port));
        table.insert_for_test(OriginEntry {
            host: "home.example".to_string(),
            origin_type: "tunnel".to_string(),
            origin_scheme: None,
            origin_host: None,
            origin_port: None,
            origin_host_header: Some("home.example".to_string()),
            atomine_gate: false,
            mode: "confidential_l7".to_string(),
            strip_client_ip: true,
            origin_tls_verify: true,
            send_edge_source_token: false,
            ..OriginEntry::default()
        });

        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-ws", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            Some(format!("http://127.0.0.1:{cp_port}")),
        )
        .with_allow_private_origins_for_test(true);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        let mut ws_client = TcpStream::connect(edge_addr).await.unwrap();
        ws_client
            .write_all(
                b"GET /chat HTTP/1.1\r\nHost: ws.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        let mut ws_buf = vec![0u8; 256];
        let n = ws_client.read(&mut ws_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&ws_buf[..n]).starts_with("HTTP/1.1 101 "));
        ws_client.write_all(b"ping-ws").await.unwrap();
        let n2 = ws_client.read(&mut ws_buf).await.unwrap();
        assert_eq!(&ws_buf[..n2], b"ping-ws");

        let mut tun_client = TcpStream::connect(edge_addr).await.unwrap();
        tun_client
            .write_all(b"GET / HTTP/1.1\r\nHost: home.example\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let tun_resp = String::from_utf8_lossy(&read_raw_http_response(&mut tun_client).await).into_owned();
        assert!(tun_resp.ends_with("TUNNEL_OK"));
    }

    #[tokio::test]
    async fn emits_signed_edge_source_only_for_platform_origins_and_strips_spoofed() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = origin_listener.accept().await.unwrap();
                let (head, _) = read_http_head(&mut sock, 65536, Duration::from_secs(5))
                    .await
                    .unwrap();
                let src = first_header(&head.headers, EDGE_SOURCE_HEADER).unwrap_or("");
                let auth = first_header(&head.headers, EDGE_SOURCE_AUTH_HEADER).unwrap_or("");
                let xff = first_header(&head.headers, "x-forwarded-for").unwrap_or("");
                let body = format!("src={src}|auth={auth}|xff={xff}");
                let _ = write_http_response(&mut sock, 200, "text/plain", body.as_bytes()).await;
            }
        });

        let mut platform = public_origin("elektrine.test", origin_port);
        platform.send_edge_source_token = true;
        let customer = public_origin("customer.test", origin_port);

        let mut table = OriginTable::default();
        table.insert_for_test(platform);
        table.insert_for_test(customer);

        let hasher = Arc::new(EdgeSourceHasher::from_seed_for_test(
            [0x44u8; 32],
            Some("edge-hmac-secret".to_string()),
        ));
        let conn_sources = Arc::new(ConnSourceMap::default());
        let expected_tok = hasher.hash_ip(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 42)));
        let expected_auth = hasher.sign_source_token(&expected_tok).unwrap();
        let _guard = conn_sources.register(54321, expected_tok.clone());

        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-src", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true)
        .with_source_tracking(hasher, conn_sources);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // Platform origin gets verified token from ConnSourceMap and never spoofed headers or XFF.
        let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
        c1.write_all(
            b"GET / HTTP/1.1\r\nHost: elektrine.test\r\nX-Elektrine-Edge-Local-Port: 54321\r\nX-Elektrine-Edge-Source: spoofed\r\nX-Elektrine-Edge-Source-Auth: deadbeef\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let resp1 = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
        let want = format!("src={expected_tok}|auth={expected_auth}|xff=");
        assert!(resp1.ends_with(&want), "unexpected platform resp: {resp1}");

        // Third-party customer origin gets NEITHER edge source token NOR spoofed headers NOR XFF.
        let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
        c2.write_all(
            b"GET / HTTP/1.1\r\nHost: customer.test\r\nX-Elektrine-Edge-Local-Port: 54321\r\nX-Elektrine-Edge-Source: spoofed\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let resp2 = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
        assert!(resp2.ends_with("src=|auth=|xff="), "unexpected customer resp: {resp2}");

        // Missing ConnSourceMap entry on loopback must NEVER emit a shared hash(127.0.0.1) token.
        let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
        c3.write_all(
            b"GET / HTTP/1.1\r\nHost: elektrine.test\r\nX-Elektrine-Edge-Local-Port: 59999\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let resp3 = String::from_utf8_lossy(&read_raw_http_response(&mut c3).await).into_owned();
        assert!(resp3.ends_with("src=|auth=|xff="), "unexpected loopback fallback resp: {resp3}");
    }

    #[test]
    fn atomine_edge_gate_exempts_api_federation_and_health_endpoints() {
        assert!(is_atomine_exempt("/health", &[]));
        assert!(is_atomine_exempt("/api/edge/attestations", &[]));
        assert!(is_atomine_exempt("/.well-known/webfinger?resource=acct:a@b", &[]));
        assert!(is_atomine_exempt("/users/alice", &[]));
        assert!(is_atomine_exempt("/users/alice/inbox", &[]));
        assert!(is_atomine_exempt("/users/alice/followers", &[]));
        assert!(is_atomine_exempt("/relay", &[]));
        assert!(is_atomine_exempt("/relay/inbox", &[]));
        assert!(is_atomine_exempt("/activities/123", &[]));
        assert!(is_atomine_exempt("/contexts/456", &[]));
        assert!(is_atomine_exempt("/tags/elixir", &[]));
        assert!(is_atomine_exempt("/media_proxy/sig/abc", &[]));
        assert!(is_atomine_exempt("/dav/calendars/", &[]));
        assert!(is_atomine_exempt("/calendars", &[]));
        assert!(is_atomine_exempt("/calendars/alice/default/", &[]));
        assert!(!is_atomine_exempt("/calendar", &[]));
        assert!(is_atomine_exempt("/addressbooks", &[]));
        assert!(is_atomine_exempt("/addressbooks/alice/contacts/", &[]));
        assert!(is_atomine_exempt("/principals/users/alice", &[]));
        assert!(is_atomine_exempt("/soma-dav/alice/notes.txt", &[]));
        assert!(is_atomine_exempt("/drive-dav/alice/notes.txt", &[]));
        assert!(is_atomine_exempt("/mail/config-v1.1.xml", &[]));
        assert!(is_atomine_exempt("/autoconfig/v1.1/config-v1.1.xml", &[]));
        assert!(is_atomine_exempt("/autodiscover/autodiscover.xml", &[]));
        assert!(is_atomine_exempt("/mail.mobileconfig", &[]));
        assert!(is_atomine_exempt("/changelog.xml", &[]));
        assert!(is_atomine_exempt("/changelog.json", &[]));
        assert!(is_atomine_exempt("/finances.json", &[]));
        assert!(is_atomine_exempt("/alice.rss", &[]));
        assert!(!is_atomine_exempt("/.rss", &[]));
        assert!(!is_atomine_exempt("/some/nested/feed.rss", &[]));
        assert!(is_atomine_exempt_request("POST", "/unsubscribe/tok123", &[]));
        assert!(!is_atomine_exempt_request("GET", "/unsubscribe/tok123", &[]));
        assert!(!is_atomine_exempt_request("POST", "/unsubscribe/confirm/tok123", &[]));
        assert!(is_atomine_exempt("/dns-query", &[]));
        assert!(is_atomine_exempt(
            "/dns-query/ea94158d7892795a34a03bfb5fa77746?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB",
            &[]
        ));
        assert!(is_atomine_exempt("/dns-query/oblivious", &[]));
        assert!(is_atomine_exempt("/oauth/token", &[]));
        assert!(is_atomine_exempt("/assets/app.js", &[]));
        assert!(is_atomine_exempt("/wasm/elektrine_wasm.js", &[]));
        assert!(is_atomine_exempt("/wasm/enclave_worker.js", &[]));
        assert!(is_atomine_exempt("/wasm/elektrine_wasm_bg.wasm", &[]));
        assert!(is_atomine_exempt("/sw.js", &[]));
        assert!(is_atomine_exempt("/fonts/Geist-latin.woff2", &[]));
        assert!(is_atomine_exempt("/nodeinfo/2.0", &[]));
        assert!(is_atomine_exempt("/elektrined/SHA256SUMS", &[]));
        assert!(is_atomine_exempt("/iwa/elektrine.swbn", &[]));
        assert!(is_atomine_exempt("/iwa/update_manifest.json", &[]));
        assert!(!is_atomine_exempt("/iwa", &[]));
        assert!(is_atomine_exempt(
            "/elektrine/elektrine.git/info/refs?service=git-upload-pack",
            &[]
        ));
        assert!(is_atomine_exempt("/elektrine/elektrine.git/git-upload-pack", &[]));
        assert!(is_atomine_exempt(
            "/elektrine/elektrine.git/info/lfs/objects/batch",
            &[]
        ));
        assert!(is_atomine_exempt("/openapi/v1.yaml", &[]));
        assert!(is_atomine_exempt("/models/avatar.glb", &[]));
        // Header-based 1-header bypasses MUST NEVER exempt non-API routes.
        assert!(!is_atomine_exempt(
            "/some-page",
            &[("Authorization".to_string(), "Bearer tok".to_string())]
        ));
        assert!(!is_atomine_exempt(
            "/app",
            &[("Authorization".to_string(), "x".to_string())]
        ));
        assert!(!is_atomine_exempt(
            "/app",
            &[("Authorization".to_string(), "PrivateToken token=abc".to_string())]
        ));
        assert!(!is_atomine_exempt(
            "/app",
            &[("Authorization".to_string(), "AttestedRLN token=abc".to_string())]
        ));
        assert!(!is_atomine_exempt(
            "/app",
            &[("X-API-Key".to_string(), "1".to_string())]
        ));
        assert!(!is_atomine_exempt(
            "/app",
            &[("Signature".to_string(), "keyId=\"k\"".to_string())]
        ));
        assert!(!is_atomine_exempt(
            "/app",
            &[("Accept".to_string(), "application/json".to_string())]
        ));
        assert!(!is_atomine_exempt(
            "/alice",
            &[("Accept".to_string(), "application/activity+json".to_string())]
        ));
        assert!(!is_atomine_exempt("/app", &[]));
        assert!(!is_atomine_exempt(
            "/app",
            &[("Accept".to_string(), "text/html,application/xhtml+xml,*/*".to_string())]
        ));
    }

    #[tokio::test]
    async fn atomine_edge_gate_challenges_platform_origin_and_clears_after_pow() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5))
                .await
                .unwrap();
            let _ = write_http_response(&mut sock, 200, "text/plain", b"PLATFORM_CLEARED").await;
        });

        let mut platform = public_origin("elektrine.test", origin_addr.port());
        platform.origin_type = "platform".to_string();
        platform.atomine_gate = true;
        let mut table = OriginTable::default();
        table.insert_for_test(platform);

        let gate = Arc::new(AtomineEdgeGate::from_seed_for_test([0x55u8; 32], 4));
        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-pow-plat", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            Some(format!("http://127.0.0.1:{}", origin_addr.port())),
        )
        .with_allow_private_origins_for_test(true)
        .with_atomine_gate(true, gate);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
        c1.write_all(
            b"GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: TestUA\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let html = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
        let marker = "name=\"challenge\" value=\"";
        let start = html.find(marker).expect("platform challenge missing") + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        let challenge = &html[start..end];
        let solution = solve_test_pow(challenge, 4);

        let body = format!("challenge={challenge}&solution={solution}&return_to=%2F");
        let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
        let post = format!(
            "POST /__atomine_edge/verify HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: TestUA\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        c2.write_all(post.as_bytes()).await.unwrap();
        let verify_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
        assert!(verify_resp.starts_with("HTTP/1.1 303 "));
        let cookie_prefix = format!("Set-Cookie: {ATOMINE_COOKIE_NAME}=");
        let cstart = verify_resp.find(&cookie_prefix).unwrap() + "Set-Cookie: ".len();
        let cend = verify_resp[cstart..].find(';').unwrap() + cstart;
        let cookie_kv = &verify_resp[cstart..cend];

        let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
        let get2 = format!(
            "GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: TestUA\r\nCookie: {cookie_kv}\r\nConnection: close\r\n\r\n"
        );
        c3.write_all(get2.as_bytes()).await.unwrap();
        let final_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c3).await).into_owned();
        assert!(final_resp.ends_with("PLATFORM_CLEARED"));
    }

    #[tokio::test]
    async fn edge_unfurl_serves_direct_and_ohttp_without_contacting_origin() {
        let origin_hits = Arc::new(AtomicUsize::new(0));
        let origin_hits_bg = origin_hits.clone();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin_listener.accept().await {
                origin_hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = write_http_response(&mut sock, 200, "text/plain", b"ORIGIN").await;
            }
        });

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = target_listener.accept().await.unwrap();
                let (head, _) = read_http_head(&mut sock, 16384, Duration::from_secs(5))
                    .await
                    .unwrap();
                assert_eq!(head.path, "/news?id=7");
                let html = b"<!doctype html><html><head><title>Zero Origin News</title><meta property=\"og:description\" content=\"No origin DB saw this URL\"></head></html>";
                let _ = write_http_response(&mut sock, 200, "text/html; charset=utf-8", html).await;
            }
        });

        let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-unfurl-snp", 5, None));
        let state = EdgeProxyState::new(
            identity.clone(),
            Arc::new(RwLock::new(OriginTable::default())),
            Arc::new(EdgeMetrics::default()),
            Some(format!("http://127.0.0.1:{origin_port}")),
        )
        .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)))
        .with_unfurl_config(
            UnfurlConfig::default()
                .with_jitter_range_ms(0, 0)
                .with_allow_private_targets_for_test(true),
        );

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // 1. Direct POST /_edge/unfurl
        let payload = serde_json::json!({
            "url": format!("http://127.0.0.1:{target_port}/news?id=7&utm_source=leak&fbclid=xyz"),
            "strip_canary": true
        })
        .to_string();
        let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
        let req1 = format!(
            "POST /_edge/unfurl HTTP/1.1\r\nHost: edge\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        c1.write_all(req1.as_bytes()).await.unwrap();
        let raw1 = read_raw_http_response(&mut c1).await;
        let parsed1 = parse_http_response(&raw1).unwrap();
        assert_eq!(parsed1.status, 200);
        let json1: unfurl::UnfurlResponse = serde_json::from_slice(&parsed1.body).unwrap();
        assert_eq!(json1.title.as_deref(), Some("Zero Origin News"));
        assert_eq!(json1.fetched_by_site, "edge-unfurl-snp");
        assert!(json1.canary_warning);
        assert_eq!(json1.canary_params_stripped, vec!["utm_source", "fbclid"]);

        // 2. OHTTP-encapsulated POST /_edge/unfurl via POST /ohttp (never hits origin!)
        let bhttp_req = encode_bhttp_request(&BhttpRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "elektrine.com".to_string(),
            path: "/_edge/unfurl".to_string(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: payload.into_bytes(),
        })
        .unwrap();
        let eph_sk = [0x91u8; 32];
        let (enc_req, client_ctx) =
            encapsulate_request_deterministic(&identity.ohttp_key_config, &eph_sk, &bhttp_req)
                .unwrap();

        let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
        let req2 = format!(
            "POST /ohttp HTTP/1.1\r\nHost: edge\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            enc_req.len()
        );
        c2.write_all(req2.as_bytes()).await.unwrap();
        c2.write_all(&enc_req).await.unwrap();
        let raw2 = read_raw_http_response(&mut c2).await;
        let parsed2 = parse_http_response(&raw2).unwrap();
        assert_eq!(parsed2.status, 200);
        let dec_bhttp = decapsulate_response(&client_ctx, &parsed2.body).unwrap();
        let inner = decode_bhttp_response(&dec_bhttp).unwrap();
        assert_eq!(inner.status, 200);
        let json2: unfurl::UnfurlResponse = serde_json::from_slice(&inner.body).unwrap();
        assert_eq!(json2.title.as_deref(), Some("Zero Origin News"));
        assert_eq!(json2.description.as_deref(), Some("No origin DB saw this URL"));
        assert_eq!(json2.fetched_by_site, "edge-unfurl-snp");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn edge_unfurl_rejects_ssrf_private_ip_with_403() {
        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-unfurl-ssrf", 1, None)),
            Arc::new(RwLock::new(OriginTable::default())),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_unfurl_config(UnfurlConfig::default().with_jitter_range_ms(0, 0));

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        let payload = r#"{"url":"http://169.254.169.254/latest/meta-data/","strip_canary":true}"#;
        let mut c = TcpStream::connect(edge_addr).await.unwrap();
        let req = format!(
            "POST /_edge/unfurl HTTP/1.1\r\nHost: edge\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let raw = read_raw_http_response(&mut c).await;
        let parsed = parse_http_response(&raw).unwrap();
        assert_eq!(parsed.status, 403);
        let body: serde_json::Value = serde_json::from_slice(&parsed.body).unwrap();
        assert_eq!(body["error"], "forbidden_ip");
    }

    #[tokio::test]
    async fn blind_ohttp_relay_forwards_opaque_bytes_strips_ip_headers_and_handles_cors() {
        let opaque_req = b"\x01\x00\x20\x00\x01\x00\x01OPAQUE_ENCRYPTED_FOR_OTHER_GATEWAY_KEY".to_vec();
        let opaque_res = b"\xde\xad\xbe\xefOPAQUE_OHTTP_RESPONSE_BYTES".to_vec();

        let expected_req = opaque_req.clone();
        let gateway_res = opaque_res.clone();
        let gateway_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_port = gateway_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = gateway_listener.accept().await.unwrap();
            let (head, leftover) =
                read_http_head(&mut sock, 65536, Duration::from_secs(5))
                    .await
                    .unwrap();
            assert_eq!(head.method, "POST");
            assert_eq!(head.path, "/api/ohttp");
            assert_eq!(
                first_header(&head.headers, "content-type"),
                Some("message/ohttp-req")
            );
            for forbidden in [
                "x-forwarded-for",
                "x-real-ip",
                "forwarded",
                "x-elektrine-edge-source",
                "cf-connecting-ip",
                "true-client-ip",
                "cookie",
                "user-agent",
            ] {
                assert!(
                    first_header(&head.headers, forbidden).is_none(),
                    "blind OHTTP relay leaked header {forbidden}"
                );
            }
            let body = read_bounded_body(&mut sock, &head.headers, leftover, 65536)
                .await
                .unwrap();
            assert_eq!(body, expected_req);
            let _ = write_http_response(&mut sock, 200, "message/ohttp-res", &gateway_res).await;
        });

        // Relay uses its own unrelated keypair (proving it NEVER tries to decrypt the body).
        let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-blind-relay", 9, None));
        let state = EdgeProxyState::new(
            identity,
            Arc::new(RwLock::new(OriginTable::default())),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_ohttp_gateway_url(Some(format!("http://127.0.0.1:{gateway_port}/api/ohttp")));

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // 1. CORS preflight OPTIONS /ohttp/relay
        let mut opt_client = TcpStream::connect(edge_addr).await.unwrap();
        opt_client
            .write_all(
                b"OPTIONS /ohttp/relay HTTP/1.1\r\nHost: relay.example\r\nOrigin: https://elektrine.com\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: Content-Type\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let opt_raw = read_raw_http_response(&mut opt_client).await;
        let opt_resp = parse_http_response(&opt_raw).unwrap();
        assert_eq!(opt_resp.status, 204);
        assert_eq!(
            first_header(&opt_resp.headers, "access-control-allow-origin"),
            Some("*")
        );
        assert_eq!(
            first_header(&opt_resp.headers, "access-control-allow-methods"),
            Some("POST, OPTIONS")
        );
        assert_eq!(
            first_header(&opt_resp.headers, "access-control-allow-headers"),
            Some("Content-Type")
        );
        assert_eq!(
            first_header(&opt_resp.headers, "cache-control"),
            Some("no-store")
        );

        // 1b. GET /ohttp/relay returns 405 Method Not Allowed instead of 404 Unknown host
        let mut get_client = TcpStream::connect(edge_addr).await.unwrap();
        get_client
            .write_all(
                b"GET /ohttp/relay HTTP/1.1\r\nHost: relay.example\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let get_raw = read_raw_http_response(&mut get_client).await;
        let get_resp = parse_http_response(&get_raw).unwrap();
        assert_eq!(get_resp.status, 405);
        assert!(
            String::from_utf8_lossy(&get_resp.body).contains("Blind OHTTP Relay (RFC 9458)"),
            "unexpected body: {}",
            String::from_utf8_lossy(&get_resp.body)
        );

        // 2. Reject invalid Content-Type with 415 + CORS
        let mut bad_ct_client = TcpStream::connect(edge_addr).await.unwrap();
        bad_ct_client
            .write_all(
                b"POST /ohttp/relay HTTP/1.1\r\nHost: relay.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            )
            .await
            .unwrap();
        let bad_ct_raw = read_raw_http_response(&mut bad_ct_client).await;
        let bad_ct_resp = parse_http_response(&bad_ct_raw).unwrap();
        assert_eq!(bad_ct_resp.status, 415);
        assert_eq!(
            first_header(&bad_ct_resp.headers, "access-control-allow-origin"),
            Some("*")
        );

        // 3. Blind POST /ohttp/relay forwards opaque bytes & strips all IP headers
        let mut relay_client = TcpStream::connect(edge_addr).await.unwrap();
        let req_head = format!(
            concat!(
                "POST /ohttp/relay HTTP/1.1\r\n",
                "Host: relay.example\r\n",
                "Origin: https://elektrine.com\r\n",
                "Content-Type: message/ohttp-req\r\n",
                "X-Forwarded-For: 203.0.113.55\r\n",
                "X-Real-IP: 203.0.113.55\r\n",
                "Forwarded: for=203.0.113.55\r\n",
                "X-Elektrine-Edge-Source: spoofed-source\r\n",
                "CF-Connecting-IP: 203.0.113.55\r\n",
                "True-Client-IP: 203.0.113.55\r\n",
                "Cookie: session=secret\r\n",
                "User-Agent: SecretBrowser/1.0\r\n",
                "Content-Length: {}\r\n",
                "Connection: close\r\n\r\n"
            ),
            opaque_req.len()
        );
        relay_client.write_all(req_head.as_bytes()).await.unwrap();
        relay_client.write_all(&opaque_req).await.unwrap();
        let relay_raw = read_raw_http_response(&mut relay_client).await;
        let relay_resp = parse_http_response(&relay_raw).unwrap();
        assert_eq!(relay_resp.status, 200);
        assert_eq!(
            first_header(&relay_resp.headers, "content-type"),
            Some("message/ohttp-res")
        );
        assert_eq!(
            first_header(&relay_resp.headers, "access-control-allow-origin"),
            Some("*")
        );
        assert_eq!(
            first_header(&relay_resp.headers, "access-control-allow-methods"),
            Some("POST, OPTIONS")
        );
        assert_eq!(
            first_header(&relay_resp.headers, "access-control-allow-headers"),
            Some("Content-Type")
        );
        assert_eq!(
            first_header(&relay_resp.headers, "cache-control"),
            Some("no-store")
        );
        assert_eq!(relay_resp.body, opaque_res);

        // 4. GET /.well-known/ohttp-gateway also serves CORS headers
        let mut wk_client = TcpStream::connect(edge_addr).await.unwrap();
        wk_client
            .write_all(
                b"GET /.well-known/ohttp-gateway HTTP/1.1\r\nHost: relay.example\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let wk_raw = read_raw_http_response(&mut wk_client).await;
        let wk_resp = parse_http_response(&wk_raw).unwrap();
        assert_eq!(wk_resp.status, 200);
        assert_eq!(
            first_header(&wk_resp.headers, "content-type"),
            Some("application/ohttp-keys")
        );
        assert_eq!(
            first_header(&wk_resp.headers, "access-control-allow-origin"),
            Some("*")
        );
    }

    fn format_utc_hour(unix_secs: u64) -> String {
        let days = (unix_secs / 86_400) as i64;
        let hour = (unix_secs % 86_400) / 3600;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if m <= 2 { y + 1 } else { y };
        format!("{year:04}-{m:02}-{d:02}T{hour:02}")
    }

    #[tokio::test]
    async fn atomine_gate_blocks_auth_header_bypass_and_allows_privacy_pass_and_attested_rln() {
        use data_encoding::BASE64URL_NOPAD;
        use ed25519_dalek::{Signer, SigningKey};
        use elektrine_core::attested_rln::{
            RLN_PROTOCOL_VERSION, RlnRootBundle, RlnRootSignature, RlnWitness, bytes_to_fe4,
            canonical_root_bundle_payload, commit_identity, derive_scope, fe4_to_hex,
            hash_message, merkle_root_and_path, prove_rln,
        };
        use rsa::pkcs8::EncodePublicKey;
        use rsa::pss::SigningKey as RsaPssSigningKey;
        use rsa::signature::{RandomizedSigner, SignatureEncoding};
        use rsa::{PrivateKey, PublicKey};
        use sha2::Sha384;

        use crate::attested_rln::{AttestedRlnEnvelope, RlnTrustedKeyEntry};
        use crate::privacy_pass::{
            TOKEN_INPUT_LEN, TOKEN_TYPE_BLIND_RSA, expected_challenge_digest,
        };

        struct DetRng(u64);
        impl rsa::rand_core::TryRng for DetRng {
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
        impl rsa::rand_core::TryCryptoRng for DetRng {}

        let origin_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = origin_hits.clone();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin_listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5)).await;
                let _ = write_http_response(&mut sock, 200, "text/plain", b"ORIGIN_SECRET").await;
            }
        });

        // Build Privacy Pass RSA keypair & valid token for `gated.example`.
        let mut rng = DetRng(0xCAFE_BABE_1234_5678);
        let priv_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = PublicKey::from(&priv_key);
        let spki_der = pub_key.to_public_key_der().unwrap().into_vec();
        let spki_b64 = BASE64URL_NOPAD.encode(&spki_der);
        let kid: [u8; 32] = Sha256::digest(&spki_der).into();
        let nonce = [0x19u8; 32];
        let challenge_digest = expected_challenge_digest("gated.example");
        let mut token_input = Vec::with_capacity(TOKEN_INPUT_LEN);
        token_input.extend_from_slice(&TOKEN_TYPE_BLIND_RSA.to_be_bytes());
        token_input.extend_from_slice(&nonce);
        token_input.extend_from_slice(&challenge_digest);
        token_input.extend_from_slice(&kid);
        let rsa_signer = RsaPssSigningKey::<Sha384>::new(priv_key);
        let sig = rsa_signer.sign_with_rng(&mut rng, &token_input);
        let mut pp_token = token_input;
        pp_token.extend_from_slice(&sig.to_bytes());
        let pp_auth_hdr = format!("PrivateToken token=\"{}\"", BASE64URL_NOPAD.encode(&pp_token));

        // Build Attested RLN trusted issuer key + valid proof + same-slot double-spend proof.
        let rln_sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let rln_secret = bytes_to_fe4(b"proxy-rln-test\0", b"alice");
        let commitment = commit_identity(&rln_secret);
        let other = commit_identity(&bytes_to_fe4(b"proxy-rln-test\0", b"bob"));
        let (root, siblings, bits) = merkle_root_and_path(&[other, commitment], 1).unwrap();
        let now = AtomineEdgeGate::unix_now();
        let epoch = format_utc_hour(now);
        let mut root_bundle = RlnRootBundle {
            version: RLN_PROTOCOL_VERSION.to_string(),
            tier: "vdf".to_string(),
            tree_id: "tree-test".to_string(),
            epoch: epoch.clone(),
            leaf_count: 2,
            merkle_root_hex: fe4_to_hex(&root),
            issued_at: now.saturating_sub(10),
            expires_at: now + 3600,
            signatures: Vec::new(),
        };
        let bundle_sig = rln_sk.sign(canonical_root_bundle_payload(&root_bundle).as_bytes());
        root_bundle.signatures.push(RlnRootSignature {
            key_id: "monarch-test".to_string(),
            signer: "monarch-ca-sev-snp".to_string(),
            signature_b64url: BASE64URL_NOPAD.encode(bundle_sig.to_bytes().as_slice()),
        });
        let scope = derive_scope("gated.example", &epoch, 0);
        let p1 = prove_rln(
            &RlnWitness {
                secret: rln_secret,
                merkle_siblings: siblings.clone(),
                merkle_path_bits: bits.clone(),
            },
            &root,
            &scope,
            &hash_message(b"GET /app#1"),
        )
        .unwrap();
        let env1 = AttestedRlnEnvelope {
            proof: p1,
            root_bundle: root_bundle.clone(),
            epoch: epoch.clone(),
            slot: 0,
            message: "GET /app#1".to_string(),
        };
        let rln_hdr1 = format!(
            "AttestedRLN token=\"{}\"",
            BASE64URL_NOPAD.encode(serde_json::to_vec(&env1).unwrap().as_slice())
        );

        let p2 = prove_rln(
            &RlnWitness {
                secret: rln_secret,
                merkle_siblings: siblings,
                merkle_path_bits: bits,
            },
            &root,
            &scope,
            &hash_message(b"GET /app#2"),
        )
        .unwrap();
        let env2 = AttestedRlnEnvelope {
            proof: p2,
            root_bundle,
            epoch,
            slot: 0,
            message: "GET /app#2".to_string(),
        };
        let rln_hdr2 = format!(
            "AttestedRLN token=\"{}\"",
            BASE64URL_NOPAD.encode(serde_json::to_vec(&env2).unwrap().as_slice())
        );

        let mut gated = public_origin("gated.example", origin_port);
        gated.atomine_gate = true;
        let mut table = OriginTable::default();
        table.insert_for_test(gated);
        table.set_privacy_pass_keys_for_test(vec![spki_b64]);
        table.set_attested_rln_keys_for_test(
            vec![RlnTrustedKeyEntry {
                key_id: "monarch-test".to_string(),
                pubkey_b64url: BASE64URL_NOPAD.encode(rln_sk.verifying_key().as_bytes()),
            }],
            1,
        );

        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-rln", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true)
        .with_atomine_gate(true, Arc::new(AtomineEdgeGate::from_seed_for_test([0x22u8; 32], 4)));

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // 1. `Authorization: x`, `X-API-Key: 1`, and `Accept: application/json` MUST NOT bypass Atomine PoW.
        for extra_hdr in [
            "Authorization: x",
            "X-API-Key: 1",
            "Accept: application/json",
            "Signature: keyId=\"spoof\"",
        ] {
            let mut c = TcpStream::connect(edge_addr).await.unwrap();
            let req = format!(
                "GET /app HTTP/1.1\r\nHost: gated.example\r\n{extra_hdr}\r\nConnection: close\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let resp = String::from_utf8_lossy(&read_raw_http_response(&mut c).await).into_owned();
            assert!(
                !resp.contains("ORIGIN_SECRET") && resp.contains("name=\"challenge\""),
                "header `{extra_hdr}` bypassed Atomine PoW! resp={resp}"
            );
        }
        assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

        // 2. Invalid AttestedRLN token MUST be rejected with 403 (never bypasses PoW).
        let mut c_bad_rln = TcpStream::connect(edge_addr).await.unwrap();
        c_bad_rln
            .write_all(
                b"GET /app HTTP/1.1\r\nHost: gated.example\r\nAuthorization: AttestedRLN token=\"bm90LXZhbGlk\"\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let bad_rln_resp =
            String::from_utf8_lossy(&read_raw_http_response(&mut c_bad_rln).await).into_owned();
        assert!(bad_rln_resp.starts_with("HTTP/1.1 403 "), "resp={bad_rln_resp}");
        assert!(bad_rln_resp.contains("rln_rejected"));
        assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

        // 3. Valid Privacy Pass token passes straight through to origin (and replay is rejected).
        let mut c_pp = TcpStream::connect(edge_addr).await.unwrap();
        let pp_req = format!(
            "GET /app HTTP/1.1\r\nHost: gated.example\r\nAuthorization: {pp_auth_hdr}\r\nConnection: close\r\n\r\n"
        );
        c_pp.write_all(pp_req.as_bytes()).await.unwrap();
        let pp_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c_pp).await).into_owned();
        assert!(pp_resp.ends_with("ORIGIN_SECRET"), "valid Privacy Pass failed: {pp_resp}");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

        let mut c_pp_replay = TcpStream::connect(edge_addr).await.unwrap();
        c_pp_replay.write_all(pp_req.as_bytes()).await.unwrap();
        let pp_replay_resp =
            String::from_utf8_lossy(&read_raw_http_response(&mut c_pp_replay).await).into_owned();
        assert!(!pp_replay_resp.contains("ORIGIN_SECRET"));
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

        // 4. Valid Attested RLN proof passes straight through to origin, and same-slot double-spend triggers Shamir slash (403).
        let mut c_rln1 = TcpStream::connect(edge_addr).await.unwrap();
        let rln_req1 = format!(
            "GET /app HTTP/1.1\r\nHost: gated.example\r\nAuthorization: {rln_hdr1}\r\nConnection: close\r\n\r\n"
        );
        c_rln1.write_all(rln_req1.as_bytes()).await.unwrap();
        let rln_resp1 =
            String::from_utf8_lossy(&read_raw_http_response(&mut c_rln1).await).into_owned();
        assert!(rln_resp1.ends_with("ORIGIN_SECRET"), "valid AttestedRLN failed: {rln_resp1}");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 2);

        let mut c_rln2 = TcpStream::connect(edge_addr).await.unwrap();
        let rln_req2 = format!(
            "GET /app HTTP/1.1\r\nHost: gated.example\r\nAuthorization: {rln_hdr2}\r\nConnection: close\r\n\r\n"
        );
        c_rln2.write_all(rln_req2.as_bytes()).await.unwrap();
        let rln_resp2 =
            String::from_utf8_lossy(&read_raw_http_response(&mut c_rln2).await).into_owned();
        assert!(rln_resp2.starts_with("HTTP/1.1 403 "), "expected slash 403, got {rln_resp2}");
        assert!(rln_resp2.contains("rln_slashed"), "expected rln_slashed, got {rln_resp2}");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn tls_allow_and_unfurl_enforce_access_control_and_rate_limits() {
        assert!(!is_tls_allow_permitted("203.0.113.5".parse().unwrap(), &[]));
        assert!(is_tls_allow_permitted("127.0.0.1".parse().unwrap(), &[]));
        assert!(!is_tls_allow_permitted(
            "127.0.0.1".parse().unwrap(),
            &[("X-Forwarded-Proto".to_string(), "https".to_string())]
        ));
        assert!(!is_tls_allow_permitted(
            "127.0.0.1".parse().unwrap(),
            &[(EDGE_LOCAL_PORT_HEADER.to_string(), "55555".to_string())]
        ));

        let mut table = OriginTable::default();
        table.insert_for_test(public_origin("allowed.example", 8080));
        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-acl", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_site_token(Some(Zeroizing::new("ess_valid_token".to_string())))
        .with_endpoint_rate_limits(2, 2)
        .with_unfurl_config(UnfurlConfig::default().with_jitter_range_ms(0, 0));

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // Caddy-proxied `/_edge/tls/allow` MUST return 403 even over loopback.
        let mut c_tls = TcpStream::connect(edge_addr).await.unwrap();
        c_tls
            .write_all(
                b"GET /_edge/tls/allow?domain=allowed.example HTTP/1.1\r\nHost: allowed.example\r\nX-Forwarded-Proto: https\r\nX-Elektrine-Edge-Local-Port: 41234\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let r_tls = String::from_utf8_lossy(&read_raw_http_response(&mut c_tls).await).into_owned();
        assert!(r_tls.starts_with("HTTP/1.1 403 "), "proxied tls/allow must be 403: {r_tls}");

        // Unauthenticated Caddy-proxied `POST /_edge/unfurl` MUST return 403.
        let payload = r#"{"url":"http://169.254.169.254/","strip_canary":true}"#;
        let mut c_unauth = TcpStream::connect(edge_addr).await.unwrap();
        let unauth_req = format!(
            "POST /_edge/unfurl HTTP/1.1\r\nHost: edge\r\nX-Forwarded-Proto: https\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        c_unauth.write_all(unauth_req.as_bytes()).await.unwrap();
        let r_unauth = parse_http_response(&read_raw_http_response(&mut c_unauth).await).unwrap();
        assert_eq!(r_unauth.status, 403);
        assert!(String::from_utf8_lossy(&r_unauth.body).contains("unfurl_forbidden"));

        // Direct loopback `/_edge/unfurl` is rate-limited after 2 requests -> 3rd gets 429.
        for expected_status in [403u16, 403u16, 429u16] {
            let mut c = TcpStream::connect(edge_addr).await.unwrap();
            let req = format!(
                "POST /_edge/unfurl HTTP/1.1\r\nHost: edge\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let parsed = parse_http_response(&read_raw_http_response(&mut c).await).unwrap();
            assert_eq!(parsed.status, expected_status);
        }
    }

    #[tokio::test]
    async fn ohttp_rejects_unknown_authority_and_enforces_rate_limiter() {
        let origin_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = origin_hits.clone();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin_listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5)).await;
                let _ = write_http_response(&mut sock, 200, "text/plain", b"UPSTREAM_OK").await;
            }
        });

        let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-ohttp-acl", 7, None));
        let state = EdgeProxyState::new(
            identity.clone(),
            Arc::new(RwLock::new(OriginTable::default())),
            Arc::new(EdgeMetrics::default()),
            Some(format!("http://127.0.0.1:{origin_port}")),
        )
        .with_endpoint_rate_limits(10, 2);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        let send_ohttp = |authority: &str, seed: u8| {
            let id = identity.clone();
            let auth = authority.to_string();
            async move {
                let bhttp_req = encode_bhttp_request(&BhttpRequest {
                    method: "GET".to_string(),
                    scheme: "https".to_string(),
                    authority: auth,
                    path: "/test".to_string(),
                    headers: vec![],
                    body: Vec::new(),
                })
                .unwrap();
                let (enc_req, client_ctx) =
                    encapsulate_request_deterministic(&id.ohttp_key_config, &[seed; 32], &bhttp_req)
                        .unwrap();
                let mut c = TcpStream::connect(edge_addr).await.unwrap();
                let req = format!(
                    "POST /ohttp HTTP/1.1\r\nHost: edge\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    enc_req.len()
                );
                c.write_all(req.as_bytes()).await.unwrap();
                c.write_all(&enc_req).await.unwrap();
                let resp = parse_http_response(&read_raw_http_response(&mut c).await).unwrap();
                (resp, client_ctx)
            }
        };

        // 1. Unknown attacker-controlled authority MUST be rejected (inner 404, 0 hits to upstream).
        let (outer1, ctx1) = send_ohttp("evil.attacker.example", 0x11).await;
        assert_eq!(outer1.status, 200);
        let inner1 = decode_bhttp_response(&decapsulate_response(&ctx1, &outer1.body).unwrap()).unwrap();
        assert_eq!(inner1.status, 404);
        assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

        // 2. Authority matching default_ohttp_upstream host IS allowed.
        let (outer2, ctx2) = send_ohttp(&format!("127.0.0.1:{origin_port}"), 0x22).await;
        assert_eq!(outer2.status, 200);
        let inner2 = decode_bhttp_response(&decapsulate_response(&ctx2, &outer2.body).unwrap()).unwrap();
        assert_eq!(inner2.status, 200);
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

        // 3. 3rd request exceeds ohttp_rate_limit_per_min=2 -> outer 429 Too Many Requests.
        let (outer3, _) = send_ohttp(&format!("127.0.0.1:{origin_port}"), 0x33).await;
        assert_eq!(outer3.status, 429);
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn bounded_upstream_response_rejects_oversized_and_stalled_streams() {
        let oversized = vec![b'A'; 1025];
        let mut cursor = std::io::Cursor::new(oversized);
        assert!(
            read_bounded_upstream_response(&mut cursor, 1024, Duration::from_secs(1))
                .await
                .is_err()
        );

        let exact = vec![b'B'; 1024];
        let mut ok_cursor = std::io::Cursor::new(exact.clone());
        let read_back = read_bounded_upstream_response(&mut ok_cursor, 1024, Duration::from_secs(1))
            .await
            .expect("exact limit succeeds");
        assert_eq!(read_back, exact);

        // Stalled upstream hits read timeout instead of hanging indefinitely.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        assert!(
            read_bounded_upstream_response(&mut client, 1024, Duration::from_millis(50))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn nested_two_hop_ohttp_forwards_to_allowlisted_peer_relay_and_rejects_unlisted() {
        // Mock Hop 2 (/ohttp/relay) that echoes back a fake message/ohttp-res
        // and verifies zero client identifying headers leaked across hops.
        let hop2_hits = Arc::new(AtomicUsize::new(0));
        let hop2_hits_bg = hop2_hits.clone();
        let hop2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hop2_port = hop2_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = hop2_listener.accept().await {
                let (head, leftover) =
                    read_http_head(&mut sock, 65536, Duration::from_secs(5))
                        .await
                        .unwrap();
                let body = read_bounded_body(&mut sock, &head.headers, leftover, 65536)
                    .await
                    .unwrap();
                assert_eq!(head.method, "POST");
                assert_eq!(head.path, "/ohttp/relay");
                assert!(first_header(&head.headers, "x-forwarded-for").is_none());
                assert!(first_header(&head.headers, "x-secret-client-leak").is_none());
                assert_eq!(body, b"INNER_OPAQUE_OHTTP_REQ");
                hop2_hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = write_http_response(
                    &mut sock,
                    200,
                    "message/ohttp-res",
                    b"INNER_OPAQUE_OHTTP_RES",
                )
                .await;
            }
        });

        let mut table = OriginTable::default();
        table.insert_ohttp_relay_for_test(
            "hop2.nodes.elektrine.net",
            &format!("http://127.0.0.1:{hop2_port}/ohttp/relay"),
        );

        let hop1_identity = Arc::new(EdgeRuntimeIdentity::generate(
            "hop1.nodes.elektrine.net",
            9,
            None,
        ));
        let mut hop1_state = EdgeProxyState::new(
            hop1_identity.clone(),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        );
        hop1_state.allow_private_origins = true;

        let hop1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hop1_addr = hop1_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(hop1_listener, hop1_state).await;
        });

        let send_nested = |target_authority: &str, seed: u8| {
            let id = hop1_identity.clone();
            let auth = target_authority.to_string();
            async move {
                let bhttp_req = encode_bhttp_request(&BhttpRequest {
                    method: "POST".to_string(),
                    scheme: "https".to_string(),
                    authority: auth,
                    path: "/ohttp/relay".to_string(),
                    headers: vec![
                        ("content-type".to_string(), "message/ohttp-req".to_string()),
                        ("x-secret-client-leak".to_string(), "must-strip".to_string()),
                    ],
                    body: b"INNER_OPAQUE_OHTTP_REQ".to_vec(),
                })
                .unwrap();
                let (enc_req, client_ctx) =
                    encapsulate_request_deterministic(&id.ohttp_key_config, &[seed; 32], &bhttp_req)
                        .unwrap();
                let mut c = TcpStream::connect(hop1_addr).await.unwrap();
                let req = format!(
                    "POST /ohttp HTTP/1.1\r\nHost: hop1.nodes.elektrine.net\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    enc_req.len()
                );
                c.write_all(req.as_bytes()).await.unwrap();
                c.write_all(&enc_req).await.unwrap();
                let resp = parse_http_response(&read_raw_http_response(&mut c).await).unwrap();
                (resp, client_ctx)
            }
        };

        // 1. Allowlisted peer relay succeeds and strips client headers.
        let (outer_ok, ctx_ok) = send_nested("hop2.nodes.elektrine.net", 0x41).await;
        assert_eq!(outer_ok.status, 200);
        let inner_ok =
            decode_bhttp_response(&decapsulate_response(&ctx_ok, &outer_ok.body).unwrap()).unwrap();
        assert_eq!(inner_ok.status, 200);
        assert_eq!(inner_ok.body, b"INNER_OPAQUE_OHTTP_RES");
        assert_eq!(hop2_hits.load(Ordering::SeqCst), 1);

        // 2. Unlisted relay authority is strictly rejected (403) with 0 outbound hits.
        let (outer_bad, ctx_bad) = send_nested("evil.attacker.example", 0x42).await;
        assert_eq!(outer_bad.status, 200);
        let inner_bad =
            decode_bhttp_response(&decapsulate_response(&ctx_bad, &outer_bad.body).unwrap())
                .unwrap();
        assert_eq!(inner_bad.status, 403);
        assert_eq!(hop2_hits.load(Ordering::SeqCst), 1);

        // 3. Self-looping to own hostname is strictly rejected (403).
        let (outer_self, ctx_self) = send_nested("hop1.nodes.elektrine.net", 0x43).await;
        assert_eq!(outer_self.status, 200);
        let inner_self =
            decode_bhttp_response(&decapsulate_response(&ctx_self, &outer_self.body).unwrap())
                .unwrap();
        assert_eq!(inner_self.status, 403);
    }

    #[test]
    fn transient_accept_errors_do_not_crash_edge_listeners() {
        assert_eq!(
            classify_accept_error(&std::io::Error::from(std::io::ErrorKind::ConnectionAborted)),
            AcceptErrorAction::RetryImmediate
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
            AcceptErrorAction::RetryImmediate
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from(std::io::ErrorKind::Interrupted)),
            AcceptErrorAction::RetryImmediate
        );
        #[cfg(unix)]
        {
            assert_eq!(
                classify_accept_error(&std::io::Error::from_raw_os_error(libc::EMFILE)),
                AcceptErrorAction::RetryWithBackoff
            );
            assert_eq!(
                classify_accept_error(&std::io::Error::from_raw_os_error(libc::ENFILE)),
                AcceptErrorAction::RetryWithBackoff
            );
            assert_eq!(
                classify_accept_error(&std::io::Error::from_raw_os_error(libc::ENOBUFS)),
                AcceptErrorAction::RetryWithBackoff
            );
            assert_eq!(
                classify_accept_error(&std::io::Error::from_raw_os_error(libc::EPROTO)),
                AcceptErrorAction::RetryImmediate
            );
            assert_eq!(
                classify_accept_error(&std::io::Error::from_raw_os_error(libc::EPERM)),
                AcceptErrorAction::RetryImmediate
            );
            assert_eq!(
                classify_accept_error(&std::io::Error::from_raw_os_error(libc::EBADF)),
                AcceptErrorAction::Fatal
            );
        }
    }

    #[tokio::test]
    async fn forward_http_times_out_on_stalled_tls_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hold_server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let tls = build_tls_connector();
        let started = std::time::Instant::now();
        let res = forward_http_with_timeouts(
            &tls,
            &format!("https://127.0.0.1:{}", addr.port()),
            "POST",
            "/_edge/site/v1/heartbeat",
            "elektrine.com",
            &[],
            b"{}",
            Duration::from_millis(80),
            Duration::from_millis(80),
        )
        .await;
        assert!(res.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "stalled TLS handshake should fail promptly, took {:?}",
            started.elapsed()
        );
        hold_server.abort();
    }

    #[test]
    fn decode_chunked_body_rejects_usize_max_overflow_and_bad_hex() {
        assert!(decode_chunked_body(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"+5\r\nhello\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"5\r\nhelloXX0\r\n\r\n").is_err());
        assert_eq!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n").unwrap(), b"hello");
    }

    #[test]
    fn h8_framing_and_connection_nomination_hardening() {
        // Connection header must never nominate Content-Length, Transfer-Encoding, or Host.
        let nominated = connection_nominated_headers(&[(
            "Connection".to_string(),
            "keep-alive, Content-Length, Transfer-Encoding, Host, X-Custom-Hop".to_string(),
        )]);
        assert_eq!(nominated, vec!["x-custom-hop".to_string()]);

        // Reject non-chunked TE + CL smuggling, duplicate TE, and signed CL.
        assert!(inspect_body_framing(&[
            ("Transfer-Encoding".to_string(), "gzip".to_string()),
            ("Content-Length".to_string(), "5".to_string()),
        ])
        .is_err());
        assert!(inspect_body_framing(&[
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
        ])
        .is_err());
        assert!(inspect_body_framing(&[(
            "Transfer-Encoding".to_string(),
            "gzip, chunked".to_string(),
        )])
        .is_err());
        assert!(inspect_body_framing(&[(
            "Content-Length".to_string(),
            "+10".to_string(),
        )])
        .is_err());
        assert_eq!(
            inspect_body_framing(&[(
                "Transfer-Encoding".to_string(),
                "chunked".to_string(),
            )]),
            Ok(BodyFraming::Chunked)
        );
    }

    #[tokio::test]
    async fn h9_ohttp_scrubs_headers_blocks_blind_l4_and_enforces_atomine_gate() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let (head, leftover) =
                read_http_head(&mut sock, 65536, Duration::from_secs(5))
                    .await
                    .unwrap();
            let _ = read_bounded_body(&mut sock, &head.headers, leftover, 65536)
                .await
                .unwrap();
            assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-original-url")));
            assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")));
            assert_eq!(first_header(&head.headers, "x-forwarded-proto"), Some("https"));
            assert_eq!(first_header(&head.headers, "x-elektrine-edge-proxy"), Some("1"));
            assert_eq!(first_header(&head.headers, "host"), Some("sub.wild.test"));
            let _ = write_http_response(&mut sock, 200, "text/plain", b"scrubbed-ok").await;
        });

        let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-ohttp-sec", 5, None));
        let mut table_inner = OriginTable::default();
        let mut blind = public_origin("blind.test", origin_addr.port());
        blind.mode = "blind_l4".to_string();
        table_inner.insert_for_test(blind);

        let mut gated = public_origin("gated.test", origin_addr.port());
        gated.atomine_gate = true;
        table_inner.insert_for_test(gated);

        let mut wild = public_origin("*.wild.test", origin_addr.port());
        wild.origin_host_header = Some("*.wild.test".to_string());
        table_inner.insert_for_test(wild);

        let state = EdgeProxyState::new(
            identity.clone(),
            Arc::new(RwLock::new(table_inner)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true)
        .with_atomine_gate(true, Arc::new(AtomineEdgeGate::generate(4)));

        let send_ohttp = |req: BhttpRequest, sk: [u8; 32]| {
            let identity = identity.clone();
            let state = state.clone();
            async move {
                let raw = encode_bhttp_request(&req).unwrap();
                let (enc, ctx) =
                    encapsulate_request_deterministic(&identity.ohttp_key_config, &sk, &raw)
                        .unwrap();
                let (status, _, body) = handle_ohttp_request(&state, "src-tok", &enc).await;
                assert_eq!(status, 200);
                let dec = decapsulate_response(&ctx, &body).unwrap();
                decode_bhttp_response(&dec).unwrap()
            }
        };

        // 1. blind_l4 rejected with 421
        let r_blind = send_ohttp(
            BhttpRequest {
                method: "GET".into(),
                scheme: "https".into(),
                authority: "blind.test".into(),
                path: "/".into(),
                headers: vec![],
                body: vec![],
            },
            [0x11; 32],
        )
        .await;
        assert_eq!(r_blind.status, 421);

        // 2. atomine_gate enforced on unauthenticated OHTTP
        let r_gated = send_ohttp(
            BhttpRequest {
                method: "GET".into(),
                scheme: "https".into(),
                authority: "gated.test".into(),
                path: "/private".into(),
                headers: vec![],
                body: vec![],
            },
            [0x22; 32],
        )
        .await;
        assert_eq!(r_gated.status, 403);

        // 3. wildcard origin_host_header guarded & untrusted headers scrubbed
        let r_wild = send_ohttp(
            BhttpRequest {
                method: "GET".into(),
                scheme: "https".into(),
                authority: "sub.wild.test".into(),
                path: "/ok".into(),
                headers: vec![
                    ("X-Original-URL".into(), "/admin".into()),
                    ("X-Forwarded-For".into(), "1.2.3.4".into()),
                ],
                body: vec![],
            },
            [0x33; 32],
        )
        .await;
        assert_eq!(r_wild.status, 200);
        assert_eq!(r_wild.body, b"scrubbed-ok");
    }

    #[tokio::test]
    async fn m12_cache_buffer_overflow_flushes_already_buffered_bytes_intact() {
        let payload_len = MAX_CACHE_ENTRY_BYTES + 65_536;
        let expected_body: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        let origin_body = expected_body.clone();

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5))
                .await
                .unwrap();
            // Omit Content-Length so proxy attempts to buffer for cache and hits overflow mid-stream.
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n";
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(&origin_body).await.unwrap();
            sock.flush().await.unwrap();
        });

        let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-cache-ovf", 6, None));
        let mut table_inner = OriginTable::default();
        table_inner.insert_for_test(public_origin("big.test", origin_addr.port()));
        table_inner.insert_rule_for_test(EdgeRuleEntry {
            id: 1,
            zone_id: 1,
            zone_domain: "big.test".to_string(),
            name: "cache-big".to_string(),
            priority: 1,
            match_cfg: RuleMatch::default(),
            action: serde_json::json!({ "type": "cache", "ttl_seconds": 60 }),
        });

        let state = EdgeProxyState::new(
            identity,
            Arc::new(RwLock::new(table_inner)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true)
        .with_cache(true, DEFAULT_CACHE_MAX_BYTES)
        .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)));

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        let mut client = TcpStream::connect(edge_addr).await.unwrap();
        client
            .write_all(b"GET /huge HTTP/1.1\r\nHost: big.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let raw_resp = read_raw_http_response(&mut client).await;
        let parsed = parse_http_response(&raw_resp).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body.len(), expected_body.len());
        assert_eq!(parsed.body, expected_body);
    }

    #[test]
    fn platform_proxy_strips_browser_fingerprinting_headers_while_customer_sites_keep_them() {
        let headers = vec![
            ("User-Agent".to_string(), "Mozilla/5.0 SecretBrowser".to_string()),
            ("Accept-Language".to_string(), "fr-FR,fr;q=0.9".to_string()),
            ("Sec-CH-UA".to_string(), "\"Chromium\";v=\"131\"".to_string()),
            ("Sec-CH-UA-Platform".to_string(), "\"Linux\"".to_string()),
            ("X-Forwarded-For".to_string(), "203.0.113.10".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
            ("Authorization".to_string(), "Bearer tok".to_string()),
        ];

        let platform = build_upstream_request_head(
            "GET",
            "/api/me",
            "elektrine.com",
            &headers,
            &[],
            true,
            true,
            false,
            None,
            None,
        );
        let lower_platform = platform.to_ascii_lowercase();
        assert!(!lower_platform.contains("user-agent:"));
        assert!(!lower_platform.contains("accept-language:"));
        assert!(!lower_platform.contains("sec-ch-ua:"));
        assert!(!lower_platform.contains("sec-ch-ua-platform:"));
        assert!(!lower_platform.contains("x-forwarded-for:"));
        assert!(lower_platform.contains("accept: application/json"));
        assert!(lower_platform.contains("authorization: bearer tok"));

        let customer = build_upstream_request_head(
            "GET",
            "/",
            "customer.example",
            &headers,
            &[],
            true,
            false,
            false,
            None,
            None,
        );
        let lower_customer = customer.to_ascii_lowercase();
        assert!(lower_customer.contains("user-agent: mozilla/5.0 secretbrowser"));
        assert!(lower_customer.contains("accept-language: fr-fr,fr;q=0.9"));
        assert!(!lower_customer.contains("x-forwarded-for:"));
    }

    #[test]
    fn authenticated_origin_pull_signs_header_and_strips_spoofed_client_header() {
        let auth_val = sign_origin_auth_header(
            "super-secret-origin-key",
            "POST",
            "/webhook?ok=1",
            "shop.example.com",
            1_700_000_000,
        );
        assert!(auth_val.starts_with("v1=1700000000."));
        assert_eq!(auth_val.len(), "v1=1700000000.".len() + 64);

        let headers = vec![
            (
                "X-Elektrine-Origin-Auth".to_string(),
                "v1=9999999999.forged".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        let head = build_upstream_request_head(
            "POST",
            "/webhook?ok=1",
            "shop.example.com",
            &headers,
            &[],
            true,
            false,
            false,
            None,
            Some(&auth_val),
        );
        assert!(!head.contains("forged"));
        assert!(head.contains(&format!("X-Elektrine-Origin-Auth: {auth_val}\r\n")));
    }

    #[tokio::test]
    async fn failover_to_backup_origin_on_connect_error_and_503_and_emits_alt_svc() {
        // Guaranteed closed port for primary.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);

        // Backup origin responds 200 and asserts X-Elektrine-Origin-Auth is present.
        let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup_port = backup.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = backup.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let has_auth = req.to_ascii_lowercase().contains("x-elektrine-origin-auth: v1=");
                let body = if has_auth { "BACKUP_AUTH_OK" } else { "NO_AUTH" };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        // Flaky primary returns 503.
        let primary_503 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_503_port = primary_503.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = primary_503.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDOWN";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "dead-primary.test".to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("http".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(dead_port),
            origin_host_header: Some("dead-primary.test".to_string()),
            atomine_gate: false,
            origin_auth_secret: Some("origin-hmac-key".to_string()),
            backup_origin_urls: vec![format!("http://127.0.0.1:{backup_port}")],
            ..OriginEntry::default()
        });
        table.insert_for_test(OriginEntry {
            host: "err-primary.test".to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("http".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(primary_503_port),
            origin_host_header: Some("err-primary.test".to_string()),
            atomine_gate: false,
            origin_auth_secret: Some("origin-hmac-key".to_string()),
            backup_origin_urls: vec![format!("http://127.0.0.1:{backup_port}")],
            ..OriginEntry::default()
        });

        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-failover", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // 1) Dead primary connects to backup + sends Origin Auth + emits Alt-Svc.
        let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
        c1.write_all(b"GET /ok HTTP/1.1\r\nHost: dead-primary.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let raw1 = read_raw_http_response(&mut c1).await;
        let parsed1 = parse_http_response(&raw1).unwrap();
        assert_eq!(parsed1.status, 200);
        assert_eq!(parsed1.body, b"BACKUP_AUTH_OK");
        assert!(
            parsed1
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("alt-svc") && v.contains("h3=\":443\""))
        );

        // 2) 503 primary fails over on idempotent GET.
        let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
        c2.write_all(b"GET /ok HTTP/1.1\r\nHost: err-primary.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let raw2 = read_raw_http_response(&mut c2).await;
        let parsed2 = parse_http_response(&raw2).unwrap();
        assert_eq!(parsed2.status, 200);
        assert_eq!(parsed2.body, b"BACKUP_AUTH_OK");

        // 3) 503 primary does NOT retry non-idempotent POST.
        let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
        c3.write_all(
            b"POST /submit HTTP/1.1\r\nHost: err-primary.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        )
        .await
        .unwrap();
        let raw3 = read_raw_http_response(&mut c3).await;
        let parsed3 = parse_http_response(&raw3).unwrap();
        assert_eq!(parsed3.status, 503);
    }

    #[tokio::test]
    async fn serves_stale_if_error_and_custom_error_pages_when_origin_fails() {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);

        let mut custom_pages = std::collections::HashMap::new();
        custom_pages.insert(
            "502".to_string(),
            "<h1>Custom 502 Maintenance</h1>".to_string(),
        );

        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "stale.test".to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("http".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(dead_port),
            origin_host_header: Some("stale.test".to_string()),
            atomine_gate: false,
            cache_epoch: 7,
            stale_if_error_seconds: 3600,
            custom_error_pages: custom_pages,
            ..OriginEntry::default()
        });
        table.insert_rule_for_test(EdgeRuleEntry {
            id: 10,
            zone_id: 1,
            zone_domain: "stale.test".to_string(),
            name: "cache-all".to_string(),
            priority: 1,
            match_cfg: RuleMatch::default(),
            action: serde_json::json!({"type": "cache", "ttl_seconds": 60}),
        });

        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-stale", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true);

        // Pre-seed an expired cache entry for /cached at epoch 7 with stale window active.
        let stale_key = EdgeResponseCache::build_key_with_epoch("stale.test", "/cached", &[], 7);
        state.cache.put_with_stale(
            stale_key,
            200,
            "OK".to_string(),
            vec![("Content-Type".to_string(), "text/plain".to_string())],
            b"ALWAYS_ONLINE_BODY".to_vec(),
            0,
            3600,
        );

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // 1) /cached serves stale entry with X-Elektrine-Cache: STALE and Warning: 110.
        let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
        c1.write_all(b"GET /cached HTTP/1.1\r\nHost: stale.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let raw1 = read_raw_http_response(&mut c1).await;
        let parsed1 = parse_http_response(&raw1).unwrap();
        assert_eq!(parsed1.status, 200);
        assert_eq!(parsed1.body, b"ALWAYS_ONLINE_BODY");
        assert!(parsed1
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-elektrine-cache") && v == "STALE"));
        assert!(parsed1
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("warning") && v.contains("110")));

        // 2) /uncached serves custom 502 HTML page.
        let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
        c2.write_all(b"GET /uncached HTTP/1.1\r\nHost: stale.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let raw2 = read_raw_http_response(&mut c2).await;
        let parsed2 = parse_http_response(&raw2).unwrap();
        assert_eq!(parsed2.status, 502);
        assert_eq!(parsed2.body, b"<h1>Custom 502 Maintenance</h1>");
        assert!(parsed2
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("text/html")));
    }

    #[tokio::test]
    async fn customer_origins_do_not_inherit_platform_exempts_and_honor_feeds_rules_and_exempt_rl() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = origin.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nORIGIN_OK";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "sigkill.test".to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("http".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_port),
            origin_host_header: Some("sigkill.test".to_string()),
            atomine_gate: true,
            atomine_exempt_prefixes: vec!["/webhooks/".to_string()],
            ..OriginEntry::default()
        });
        table.insert_rule_for_test(EdgeRuleEntry {
            id: 50,
            zone_id: 1,
            zone_domain: "sigkill.test".to_string(),
            name: "bypass-posts-json".to_string(),
            priority: 1,
            match_cfg: RuleMatch {
                path_prefix: Some("/posts.json".to_string()),
                ..Default::default()
            },
            action: serde_json::json!({"type": "bypass_atomine"}),
        });

        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-exempt", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            None,
        )
        .with_allow_private_origins_for_test(true)
        .with_exempt_rate_limit_per_min(2);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // 1) Customer site does NOT inherit Elektrine's /api/ or /jmap/ exemptions: challenged by PoW.
        let mut c_api = TcpStream::connect(edge_addr).await.unwrap();
        c_api
            .write_all(b"GET /api/secret HTTP/1.1\r\nHost: sigkill.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let api_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c_api).await).into_owned();
        assert!(api_resp.contains("name=\"challenge\""), "customer /api/ must be challenged: {api_resp}");

        // 2) Universal feed /atom.xml passes through behind Atomine Gate (e.g. sigkill.is/atom.xml).
        let mut c_feed = TcpStream::connect(edge_addr).await.unwrap();
        c_feed
            .write_all(b"GET /atom.xml HTTP/1.1\r\nHost: sigkill.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let feed_resp = parse_http_response(&read_raw_http_response(&mut c_feed).await).unwrap();
        assert_eq!(feed_resp.status, 200);
        assert_eq!(feed_resp.body, b"ORIGIN_OK");

        // 3) Configured bypass_atomine Edge Rule allows /posts.json without PoW.
        let mut c_rule = TcpStream::connect(edge_addr).await.unwrap();
        c_rule
            .write_all(b"GET /posts.json HTTP/1.1\r\nHost: sigkill.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let rule_resp = parse_http_response(&read_raw_http_response(&mut c_rule).await).unwrap();
        assert_eq!(rule_resp.status, 200);
        assert_eq!(rule_resp.body, b"ORIGIN_OK");

        // 4) 3rd dynamic exempt request in the same minute hits built-in exempt_rate_limit_per_min (2) -> 429 at edge!
        let mut c_rl = TcpStream::connect(edge_addr).await.unwrap();
        c_rl.write_all(b"GET /webhooks/hook HTTP/1.1\r\nHost: sigkill.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let rl_resp = parse_http_response(&read_raw_http_response(&mut c_rl).await).unwrap();
        assert_eq!(rl_resp.status, 429);
    }

    #[tokio::test]
    async fn atomine_edge_gate_serves_head_only_link_previews_and_blocks_body_scraping() {
        let origin_hits = Arc::new(AtomicUsize::new(0));
        let origin_hits_srv = origin_hits.clone();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = origin_listener.accept().await else {
                    break;
                };
                origin_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut req_buf = [0u8; 4096];
                let n = s.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET /post/hello ") {
                    let html = concat!(
                        "<!doctype html><html><head>",
                        "<title>Hello Post</title>",
                        "<meta property=\"og:title\" content=\"Hello Post\">",
                        "<meta property=\"og:description\" content=\"Shared from Elektrine\">",
                        "<meta property=\"og:image\" content=\"https://elektrine.test/og.png\">",
                        "<meta name=\"csrf-token\" content=\"do-not-leak\">",
                        "</head><body><main>FULL_BODY_SHOULD_NOT_LEAK</main></body></html>"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: _sess=secret; HttpOnly\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /og.png ") {
                    let png = b"\x89PNG\r\n\x1a\nFAKEPNG";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nSet-Cookie: _sess=secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        png.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(png).await;
                } else if first_line.starts_with("GET /secret.json ") {
                    let body = br#"{"secret":"never-leak"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                } else {
                    let _ = s
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
                        .await;
                }
            }
        });

        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "elektrine.test".to_string(),
            origin_type: "platform".to_string(),
            atomine_gate: true,
            ..OriginEntry::default()
        });
        let state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("edge-preview-test", 1, None)),
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            Some(format!("http://{origin_addr}")),
        )
        .with_allow_private_origins_for_test(true)
        .with_cache(true, 1024 * 1024);

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(edge_listener, state).await;
        });

        // 1) Normal browser gets Atomine PoW challenge ("Security Check").
        let mut c_browser = TcpStream::connect(edge_addr).await.unwrap();
        c_browser
            .write_all(b"GET /post/hello HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Mozilla/5.0 Firefox/135.0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let browser_raw = String::from_utf8_lossy(&read_raw_http_response(&mut c_browser).await).into_owned();
        assert!(browser_raw.contains("name=\"challenge\""), "browser must be challenged");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

        // 2) Discordbot gets <head>-only OpenGraph HTML (no body, no csrf-token, no Set-Cookie).
        let mut c_discord = TcpStream::connect(edge_addr).await.unwrap();
        c_discord
            .write_all(b"GET /post/hello HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let discord_raw = read_raw_http_response(&mut c_discord).await;
        let discord_str = String::from_utf8_lossy(&discord_raw);
        assert!(discord_str.starts_with("HTTP/1.1 200 OK"), "{discord_str}");
        assert!(discord_str.contains("og:title\" content=\"Hello Post\""));
        assert!(discord_str.contains("og:description\" content=\"Shared from Elektrine\""));
        assert!(discord_str.contains("X-Elektrine-Link-Preview: head-only"));
        assert!(!discord_str.contains("FULL_BODY_SHOULD_NOT_LEAK"));
        assert!(!discord_str.contains("do-not-leak"));
        assert!(!discord_str.to_ascii_lowercase().contains("set-cookie"));
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

        // 3) Second preview fetch (Mastodon) serves straight from edge RAM cache (origin hits unchanged).
        let mut c_masto = TcpStream::connect(edge_addr).await.unwrap();
        c_masto
            .write_all(b"GET /post/hello HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: http.rb/5.2.0 (Mastodon/4.3.0; +https://mastodon.social/)\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let masto_str = String::from_utf8_lossy(&read_raw_http_response(&mut c_masto).await).into_owned();
        assert!(masto_str.contains("X-Elektrine-Cache: HIT"), "{masto_str}");
        assert!(masto_str.contains("og:title\" content=\"Hello Post\""));
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

        // 4) Preview bot fetching og:image gets raw PNG without Set-Cookie.
        let mut c_img = TcpStream::connect(edge_addr).await.unwrap();
        c_img
            .write_all(b"GET /og.png HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: facebookexternalhit/1.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let img_resp = parse_http_response(&read_raw_http_response(&mut c_img).await).unwrap();
        assert_eq!(img_resp.status, 200);
        assert_eq!(img_resp.body, b"\x89PNG\r\n\x1a\nFAKEPNG");

        // 5) Preview UA requesting JSON endpoint gets 403 without leaking JSON body.
        let mut c_json = TcpStream::connect(edge_addr).await.unwrap();
        c_json
            .write_all(b"GET /secret.json HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Discordbot/2.0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let json_resp = parse_http_response(&read_raw_http_response(&mut c_json).await).unwrap();
        assert_eq!(json_resp.status, 403);
        assert!(!String::from_utf8_lossy(&json_resp.body).contains("never-leak"));

        // 6) Preview UA carrying a Cookie header is NOT exempt and gets challenged.
        let mut c_cookie = TcpStream::connect(edge_addr).await.unwrap();
        c_cookie
            .write_all(b"GET /post/hello HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Discordbot/2.0\r\nCookie: _sess=1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let cookie_str = String::from_utf8_lossy(&read_raw_http_response(&mut c_cookie).await).into_owned();
        assert!(cookie_str.contains("name=\"challenge\""));
    }
}
