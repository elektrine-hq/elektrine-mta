use super::*;

#[derive(Debug)]
pub(crate) struct OutboundMxCertVerifier {
    pub(crate) tlsa_records: Vec<TLSA>,
    pub(crate) strict_dane: bool,
    pub(crate) strict_webpki: bool,
    pub(crate) webpki_verifier: Arc<rustls::client::WebPkiServerVerifier>,
}

impl ServerCertVerifier for OutboundMxCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if self.strict_dane && !self.tlsa_records.is_empty() {
            return verify_dane_tlsa_server_cert(
                &self.tlsa_records,
                &self.webpki_verifier,
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            );
        }

        if self.strict_webpki {
            return self.webpki_verifier.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            );
        }

        match self.webpki_verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(ok) => Ok(ok),
            Err(_) => Ok(ServerCertVerified::assertion()),
        }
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

pub(crate) fn shared_outbound_webpki() -> Result<
    (
        Arc<rustls::crypto::CryptoProvider>,
        Arc<rustls::client::WebPkiServerVerifier>,
    ),
    DispatcherError,
> {
    static SHARED: OnceLock<(
        Arc<rustls::crypto::CryptoProvider>,
        Arc<rustls::client::WebPkiServerVerifier>,
    )> = OnceLock::new();
    if let Some((provider, verifier)) = SHARED.get() {
        return Ok((Arc::clone(provider), Arc::clone(verifier)));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(|e| DispatcherError::DaneTls(e.to_string()))?;
    let _ = SHARED.set((Arc::clone(&provider), Arc::clone(&webpki_verifier)));
    Ok((provider, webpki_verifier))
}

pub(crate) fn build_outbound_smtp_tls_connector(
    tlsa_records: Vec<TLSA>,
    strict_dane: bool,
    strict_webpki: bool,
) -> Result<TlsConnector, DispatcherError> {
    if !strict_dane || tlsa_records.is_empty() {
        static STRICT_WEBPKI_CONN: OnceLock<TlsConnector> = OnceLock::new();
        static OPPORTUNISTIC_CONN: OnceLock<TlsConnector> = OnceLock::new();
        let slot = if strict_webpki {
            &STRICT_WEBPKI_CONN
        } else {
            &OPPORTUNISTIC_CONN
        };
        if let Some(cached) = slot.get() {
            return Ok(cached.clone());
        }
        let (provider, webpki_verifier) = shared_outbound_webpki()?;
        let verifier = Arc::new(OutboundMxCertVerifier {
            tlsa_records: Vec::new(),
            strict_dane: false,
            strict_webpki,
            webpki_verifier,
        });
        let cfg = RustlsClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| DispatcherError::DaneTls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cfg));
        let _ = slot.set(connector.clone());
        return Ok(connector);
    }

    let (provider, webpki_verifier) = shared_outbound_webpki()?;
    let verifier = Arc::new(OutboundMxCertVerifier {
        tlsa_records,
        strict_dane,
        strict_webpki,
        webpki_verifier,
    });

    let cfg = RustlsClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| DispatcherError::DaneTls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub(crate) const MAX_MTA_STS_CACHE_ENTRIES: usize = 2_048;
pub(crate) const MAX_MTA_STS_POLICY_BYTES: usize = 64 * 1024;
pub(crate) const MAX_MTA_STS_AGE_SECS: u64 = 31_557_600;
pub(crate) const MTA_STS_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const MTA_STS_OVERALL_DEADLINE: Duration = Duration::from_secs(15);
pub(crate) const MAX_MTA_STS_IPS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtaStsMode {
    Enforce,
    Testing,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaStsPolicy {
    pub id: String,
    pub mode: MtaStsMode,
    pub max_age: u64,
    pub mx_patterns: Vec<String>,
}

impl MtaStsPolicy {
    pub fn matches_mx(&self, mx_host: &str) -> bool {
        let host = mx_host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            return false;
        }
        for pat in &self.mx_patterns {
            if let Some(suffix) = pat.strip_prefix("*.") {
                if let Some((left_label, rest)) = host.split_once('.')
                    && !left_label.is_empty()
                    && !left_label.contains('.')
                    && rest == suffix
                {
                    return true;
                }
            } else if host == *pat {
                return true;
            }
        }
        false
    }
}

pub fn parse_mta_sts_txt_record(txt: &str) -> Option<String> {
    let mut parts = txt.split(';').map(str::trim).filter(|s| !s.is_empty());
    let first = parts.next()?;
    let (vk, vv) = first.split_once('=')?;
    if !vk.trim().eq_ignore_ascii_case("v") || vv.trim() != "STSv1" {
        return None;
    }

    let mut policy_id: Option<String> = None;
    for field in parts {
        let (k, v) = field.split_once('=')?;
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("id") {
            if policy_id.is_some()
                || val.is_empty()
                || val.len() > 32
                || !val.chars().all(|c| c.is_ascii_alphanumeric())
            {
                return None;
            }
            policy_id = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("v") {
            return None;
        }
    }
    policy_id
}

pub(crate) fn normalize_mta_sts_mx_pattern(raw: &str) -> Option<String> {
    let p = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() || p.len() > 253 {
        return None;
    }
    let check_domain = p.strip_prefix("*.").unwrap_or(p.as_str());
    if check_domain.is_empty()
        || !check_domain.contains('.')
        || check_domain.contains('*')
        || check_domain.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    for label in check_domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
    }
    Some(p)
}

pub fn parse_mta_sts_policy_body(body: &str, policy_id: &str) -> Option<MtaStsPolicy> {
    if policy_id.is_empty() || body.len() > MAX_MTA_STS_POLICY_BYTES {
        return None;
    }
    let trimmed_body = body.strip_prefix('\u{feff}').unwrap_or(body);
    let mut saw_version = false;
    let mut mode: Option<MtaStsMode> = None;
    let mut max_age: Option<u64> = None;
    let mut mx_patterns: Vec<String> = Vec::new();

    for raw_line in trimmed_body.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = line.split_once(':')?;
        let key = k_raw.trim();
        let val = v_raw.trim();
        match key {
            "version" => {
                if saw_version || val != "STSv1" {
                    return None;
                }
                saw_version = true;
            }
            "mode" => {
                if mode.is_some() {
                    return None;
                }
                mode = match val {
                    "enforce" => Some(MtaStsMode::Enforce),
                    "testing" => Some(MtaStsMode::Testing),
                    "none" => Some(MtaStsMode::None),
                    _ => return None,
                };
            }
            "max_age" => {
                if max_age.is_some() || val.is_empty() || val.len() > 10 {
                    return None;
                }
                let parsed = val.parse::<u64>().ok()?;
                max_age = Some(parsed.min(MAX_MTA_STS_AGE_SECS));
            }
            "mx" => {
                let norm = normalize_mta_sts_mx_pattern(val)?;
                if !mx_patterns.contains(&norm) {
                    mx_patterns.push(norm);
                }
            }
            _ => {}
        }
    }

    let resolved_mode = mode?;
    let resolved_max_age = max_age?;
    if !saw_version {
        return None;
    }
    if resolved_mode != MtaStsMode::None && mx_patterns.is_empty() {
        return None;
    }

    Some(MtaStsPolicy {
        id: policy_id.to_string(),
        mode: resolved_mode,
        max_age: resolved_max_age,
        mx_patterns,
    })
}

#[derive(Clone)]
pub(crate) struct CachedMtaStsEntry {
    pub(crate) policy: MtaStsPolicy,
    pub(crate) expires_at: Instant,
    pub(crate) generation: u64,
}

pub(crate) struct MtaStsPolicyCache {
    pub(crate) entries: HashMap<String, CachedMtaStsEntry>,
    pub(crate) order: VecDeque<(String, u64)>,
    pub(crate) next_generation: u64,
    pub(crate) max_entries: usize,
}

impl MtaStsPolicyCache {
    pub(crate) fn new() -> Self {
        Self::with_capacity(MAX_MTA_STS_CACHE_ENTRIES)
    }

    pub(crate) fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_generation: 0,
            max_entries: max_entries.max(1),
        }
    }

    pub(crate) fn get_unexpired(&mut self, domain: &str) -> Option<MtaStsPolicy> {
        let now = Instant::now();
        if let Some(entry) = self.entries.get(domain) {
            if entry.expires_at > now {
                return Some(entry.policy.clone());
            }
            self.entries.remove(domain);
        }
        None
    }

    pub(crate) fn put(&mut self, domain: String, policy: MtaStsPolicy) {
        if policy.max_age == 0 || policy.mode == MtaStsMode::None {
            self.entries.remove(&domain);
            return;
        }
        let now = Instant::now();
        while self.entries.len() >= self.max_entries && !self.entries.contains_key(&domain) {
            let Some((oldest, oldest_gen)) = self.order.pop_front() else {
                break;
            };
            // LOW-7: Only evict if the entry's generation matches the queued tag
            // (or it has already expired), preventing stale queue entries from
            // evicting freshly updated active policies.
            if self
                .entries
                .get(&oldest)
                .is_some_and(|e| e.generation == oldest_gen || e.expires_at <= now)
            {
                self.entries.remove(&oldest);
            }
        }
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        let ttl = Duration::from_secs(policy.max_age.min(MAX_MTA_STS_AGE_SECS));
        let expires_at = now
            .checked_add(ttl)
            .unwrap_or_else(|| now + Duration::from_secs(86_400));
        self.order.push_back((domain.clone(), generation));
        self.entries.insert(
            domain,
            CachedMtaStsEntry {
                policy,
                expires_at,
                generation,
            },
        );
        // Compact stale generation markers if the queue grows well past capacity.
        if self.order.len() > self.max_entries.saturating_mul(4) {
            let entries = &self.entries;
            self.order.retain(|(d, g)| {
                entries
                    .get(d)
                    .is_some_and(|e| e.generation == *g && e.expires_at > now)
            });
        }
    }
}

pub(crate) async fn fetch_mta_sts_https_policy(
    resolver: &TokioResolver,
    bind_ipv4: Option<IpAddr>,
    bind_ipv6: Option<IpAddr>,
    domain: &str,
    policy_id: &str,
) -> Option<MtaStsPolicy> {
    tokio::time::timeout(
        MTA_STS_OVERALL_DEADLINE,
        fetch_mta_sts_https_policy_inner(resolver, bind_ipv4, bind_ipv6, domain, policy_id),
    )
    .await
    .ok()
    .flatten()
}

async fn fetch_mta_sts_https_policy_inner(
    resolver: &TokioResolver,
    bind_ipv4: Option<IpAddr>,
    bind_ipv6: Option<IpAddr>,
    domain: &str,
    policy_id: &str,
) -> Option<MtaStsPolicy> {
    let policy_host = format!("mta-sts.{domain}");
    let lookup = tokio::time::timeout(MTA_STS_TIMEOUT, resolver.lookup_ip(policy_host.as_str()))
        .await
        .ok()?
        .ok()?;

    let public_ips: Vec<IpAddr> = lookup
        .iter()
        .filter(|ip| is_public_routable_smtp_ip(*ip))
        .take(MAX_MTA_STS_IPS)
        .collect();
    if public_ips.is_empty() {
        return None;
    }

    let mut tcp_opt: Option<TcpStream> = None;
    for ip in public_ips {
        let sock_res = match ip {
            IpAddr::V4(_) => TcpSocket::new_v4().and_then(|s| {
                if let Some(IpAddr::V4(b4)) = bind_ipv4 {
                    s.bind(SocketAddr::new(IpAddr::V4(b4), 0))?;
                }
                Ok(s)
            }),
            IpAddr::V6(_) => TcpSocket::new_v6().and_then(|s| {
                if let Some(IpAddr::V6(b6)) = bind_ipv6 {
                    s.bind(SocketAddr::new(IpAddr::V6(b6), 0))?;
                }
                Ok(s)
            }),
        };
        let Ok(sock) = sock_res else {
            continue;
        };
        if let Ok(Ok(stream)) =
            tokio::time::timeout(MTA_STS_TIMEOUT, sock.connect(SocketAddr::new(ip, 443))).await
        {
            tcp_opt = Some(stream);
            break;
        }
    }
    let tcp = tcp_opt?;

    let tls_connector = build_outbound_smtp_tls_connector(Vec::new(), false, true).ok()?;
    let server_name = ServerName::try_from(policy_host.clone()).ok()?;
    let mut tls = tokio::time::timeout(MTA_STS_TIMEOUT, tls_connector.connect(server_name, tcp))
        .await
        .ok()?
        .ok()?;

    let req = format!(
        "GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: {policy_host}\r\nUser-Agent: Elektrine-MTA/1.0\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(MTA_STS_TIMEOUT, async {
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await
    })
    .await
    .ok()?
    .ok()?;

    let mut raw_resp = Vec::with_capacity(4096);
    let max_wire = MAX_MTA_STS_POLICY_BYTES + 8192;
    let mut limited = (&mut tls).take((max_wire + 1) as u64);
    tokio::time::timeout(MTA_STS_TIMEOUT, limited.read_to_end(&mut raw_resp))
        .await
        .ok()?
        .ok()?;
    if raw_resp.len() > max_wire {
        return None;
    }

    let mut hdr_slots = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut hdr_slots);
    let body_offset = match resp.parse(&raw_resp) {
        Ok(httparse::Status::Complete(offset)) => offset,
        _ => return None,
    };
    if resp.code != Some(200) {
        return None;
    }

    let mut is_chunked = false;
    let mut content_len_opt: Option<usize> = None;
    for hdr in resp.headers {
        let name = hdr.name.trim();
        let Ok(val_str) = std::str::from_utf8(hdr.value) else {
            return None;
        };
        let val = val_str.trim();
        if name.eq_ignore_ascii_case("content-type") {
            let media_type = val.split(';').next().unwrap_or(val).trim();
            if !media_type.eq_ignore_ascii_case("text/plain") {
                return None;
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            content_len_opt = Some(val.parse::<usize>().ok()?);
        }
    }
    let body_bytes = &raw_resp[body_offset..];

    let decoded_body: Vec<u8> = if is_chunked {
        decode_http_chunked_body(body_bytes, MAX_MTA_STS_POLICY_BYTES)?
    } else if let Some(cl) = content_len_opt {
        if cl > MAX_MTA_STS_POLICY_BYTES || body_bytes.len() < cl {
            return None;
        }
        body_bytes[..cl].to_vec()
    } else {
        if body_bytes.len() > MAX_MTA_STS_POLICY_BYTES {
            return None;
        }
        body_bytes.to_vec()
    };

    let body_str = std::str::from_utf8(&decoded_body).ok()?;
    parse_mta_sts_policy_body(body_str, policy_id)
}

pub(crate) fn decode_http_chunked_body(raw: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let rel_lf = raw[cursor..].iter().position(|&b| b == b'\n')?;
        let line = raw[cursor..cursor + rel_lf]
            .strip_suffix(b"\r")
            .unwrap_or(&raw[cursor..cursor + rel_lf]);
        let size_hex = std::str::from_utf8(line).ok()?.split(';').next()?.trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).ok()?;
        cursor += rel_lf + 1;
        if chunk_size == 0 {
            return Some(out);
        }
        if out.len().saturating_add(chunk_size) > max_out || cursor + chunk_size > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[cursor..cursor + chunk_size]);
        cursor += chunk_size;
        if raw.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
        } else if raw.get(cursor) == Some(&b'\n') {
            cursor += 1;
        } else {
            return None;
        }
    }
    None
}

pub(crate) async fn resolve_mta_sts_policy_for_domain(
    resolver: &TokioResolver,
    cache: &Mutex<MtaStsPolicyCache>,
    bind_ipv4: Option<IpAddr>,
    bind_ipv6: Option<IpAddr>,
    domain: &str,
) -> Option<MtaStsPolicy> {
    let clean_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean_domain.is_empty()
        || !clean_domain.contains('.')
        || clean_domain.parse::<IpAddr>().is_ok()
    {
        return None;
    }

    let cached_policy = {
        let mut guard = cache.lock().await;
        guard.get_unexpired(&clean_domain)
    };

    let txt_name = format!("_mta-sts.{clean_domain}.");
    let txt_lookup =
        match tokio::time::timeout(MTA_STS_TIMEOUT, resolver.lookup(txt_name, RecordType::TXT))
            .await
        {
            Ok(Ok(lookup)) => lookup,
            _ => return cached_policy,
        };

    let mut valid_ids: Vec<String> = Vec::new();
    for rec in txt_lookup.answers() {
        if let RData::TXT(txt_rdata) = &rec.data {
            let mut joined = Vec::new();
            for chunk in &txt_rdata.txt_data {
                joined.extend_from_slice(chunk);
            }
            if let Ok(s) = std::str::from_utf8(&joined)
                && let Some(id) = parse_mta_sts_txt_record(s)
            {
                valid_ids.push(id);
            }
        }
    }
    if valid_ids.len() != 1 {
        return cached_policy;
    }
    let dns_id = valid_ids.remove(0);

    if let Some(ref cached) = cached_policy
        && cached.id == dns_id
    {
        return Some(cached.clone());
    }

    if let Some(fresh_policy) =
        fetch_mta_sts_https_policy(resolver, bind_ipv4, bind_ipv6, &clean_domain, &dns_id).await
    {
        let mut guard = cache.lock().await;
        guard.put(clean_domain, fresh_policy.clone());
        if fresh_policy.mode == MtaStsMode::None || fresh_policy.max_age == 0 {
            return None;
        }
        return Some(fresh_policy);
    }

    cached_policy
}
