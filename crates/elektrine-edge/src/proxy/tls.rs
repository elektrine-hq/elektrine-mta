use std::collections::HashMap;
use std::time::Instant;

use super::*;

#[derive(Debug)]
pub(super) struct NoVerifyCert {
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

pub(super) enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

const UPSTREAM_POOL_MAX_IDLE_PER_KEY: usize = 24;
const UPSTREAM_POOL_IDLE_TTL: Duration = Duration::from_secs(25);

#[derive(Default)]
pub struct UpstreamConnPool {
    idle: tokio::sync::Mutex<HashMap<String, Vec<(UpstreamStream, Instant)>>>,
}

impl UpstreamConnPool {
    pub(super) async fn pop(&self, key: &str) -> Option<UpstreamStream> {
        let mut guard = self.idle.lock().await;
        let list = guard.get_mut(key)?;
        let now = Instant::now();
        while let Some((stream, inserted_at)) = list.pop() {
            if now.saturating_duration_since(inserted_at) <= UPSTREAM_POOL_IDLE_TTL {
                return Some(stream);
            }
        }
        None
    }

    pub(super) async fn put(&self, key: String, stream: UpstreamStream) {
        let mut guard = self.idle.lock().await;
        let now = Instant::now();
        let list = guard.entry(key).or_default();
        list.retain(|(_, inserted_at)| {
            now.saturating_duration_since(*inserted_at) <= UPSTREAM_POOL_IDLE_TTL
        });
        if list.len() < UPSTREAM_POOL_MAX_IDLE_PER_KEY {
            list.push((stream, now));
        }
    }
}

pub(super) fn platform_upstream_pool_key(
    state: &EdgeProxyState,
    origin: &OriginEntry,
    customer_host: &str,
) -> Option<String> {
    if !origin.is_platform() && !crate::config_sync::is_platform_host(customer_host) {
        return None;
    }
    let base_url = state.default_ohttp_upstream.as_deref()?;
    let (scheme, host, port) = parse_base_url(base_url).ok()?;
    let sni_target = if scheme == "https" {
        if host.parse::<IpAddr>().is_ok() {
            ssrf::normalize_host(customer_host)
        } else {
            host.to_string()
        }
    } else {
        String::new()
    };
    Some(format!("{scheme}://{host}:{port}|{sni_target}"))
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

const SPLIT_EDGE_KDF_SALT: &[u8] = b"elektrine-split-edge-kdf-v2";
const SPLIT_EDGE_KDF_INFO_PREFIX: &[u8] = b"split-edge-key-v2:";
const SPLIT_EDGE_PREKEY_PREFIX: &str = "edgek2:";

/// Resolves the 32-byte per-edge signing key `K_edge` for `X-Elektrine-Split-Edge-Auth` v2.
///
/// If `secret` starts with `"edgek2:"` followed by 64 hex characters, decodes those
/// 32 bytes directly as `K_edge` so an edge node never needs the master secret or any
/// other edge's key. Otherwise derives `K_edge` via single-block RFC 5869 HKDF-SHA256.
pub fn derive_split_edge_key(secret: &str, edge_id: &str) -> Option<Zeroizing<[u8; 32]>> {
    use data_encoding::HEXLOWER_PERMISSIVE;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let trimmed = secret.trim();
    if trimmed.is_empty() || edge_id.is_empty() {
        return None;
    }
    if let Some(hex_key) = trimmed.strip_prefix(SPLIT_EDGE_PREKEY_PREFIX) {
        if hex_key.len() != 64 {
            return None;
        }
        let decoded = HEXLOWER_PERMISSIVE.decode(hex_key.as_bytes()).ok()?;
        let arr: [u8; 32] = decoded.try_into().ok()?;
        return Some(Zeroizing::new(arr));
    }

    let mut extract = <Hmac<Sha256> as KeyInit>::new_from_slice(SPLIT_EDGE_KDF_SALT)
        .expect("HMAC-SHA256 accepts any key length");
    extract.update(trimmed.as_bytes());
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(&extract.finalize().into_bytes());

    let mut expand = <Hmac<Sha256> as KeyInit>::new_from_slice(&*prk)
        .expect("HMAC-SHA256 accepts 32-byte PRK");
    expand.update(SPLIT_EDGE_KDF_INFO_PREFIX);
    expand.update(edge_id.as_bytes());
    expand.update(&[0x01]);
    let okm = expand.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&okm);
    Some(out)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_split_edge_auth_header_with_nonce(
    secret: &str,
    edge_id: &str,
    method: &str,
    host: &str,
    path: &str,
    body_sha256_hex: &str,
    now_secs: u64,
    nonce_hex: &str,
) -> Option<String> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let k_edge = derive_split_edge_key(secret, edge_id)?;
    let method_upper = method.to_ascii_uppercase();
    let canonical = format!(
        "split-edge-v2\n{edge_id}\n{method_upper}\n{host}\n{path}\n{now_secs}\n{nonce_hex}\n{body_sha256_hex}"
    );
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*k_edge)
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(canonical.as_bytes());
    let hex_sig = data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
    Some(format!("v2={now_secs}.{nonce_hex}.{hex_sig}"))
}

pub fn sign_split_edge_auth_header(
    secret: &str,
    edge_id: &str,
    method: &str,
    host: &str,
    path: &str,
    body_sha256_hex: &str,
    now_secs: u64,
) -> Option<String> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).ok()?;
    let nonce_hex = data_encoding::HEXLOWER.encode(&nonce);
    sign_split_edge_auth_header_with_nonce(
        secret,
        edge_id,
        method,
        host,
        path,
        body_sha256_hex,
        now_secs,
        &nonce_hex,
    )
}

pub(super) async fn connect_origin_upstream(
    state: &EdgeProxyState,
    origin: &OriginEntry,
    customer_host: &str,
    start_index: usize,
) -> Result<UpstreamStream, EdgeProxyError> {
    let is_platform = origin.is_platform() || crate::config_sync::is_platform_host(customer_host);
    if !is_platform && origin.origin_type == "public" {
        let tls = if origin.effective_origin_tls_verify() {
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

pub(super) async fn connect_public_upstream(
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
