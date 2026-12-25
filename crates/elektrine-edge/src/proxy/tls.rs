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

pub fn sign_split_edge_auth_header(
    secret: &str,
    edge_id: &str,
    method: &str,
    host: &str,
    path: &str,
    now_secs: u64,
) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let canonical = format!("split-edge\n{edge_id}\n{method}\n{host}\n{path}\n{now_secs}");
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(canonical.as_bytes());
    let hex_sig = data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
    format!("v1={now_secs}.{hex_sig}")
}

pub(super) async fn connect_origin_upstream(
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
