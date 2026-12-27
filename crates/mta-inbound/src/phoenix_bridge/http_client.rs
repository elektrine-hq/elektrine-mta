use super::*;

#[derive(Debug)]
pub(crate) struct ParsedHttpUrl {
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) base_path: String,
}

pub(crate) fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, AirlockError> {
    let trimmed = raw.trim();
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(AirlockError::TlsConfig(format!(
            "unsupported URL scheme: {trimmed}"
        )));
    };

    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| AirlockError::TlsConfig("invalid IPv6 host".into()))?;
        let h = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let p = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| AirlockError::TlsConfig("invalid port".into()))?
        } else {
            default_port
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| AirlockError::TlsConfig("invalid port".into()))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    Ok(ParsedHttpUrl {
        https,
        host,
        port,
        base_path: path_part.trim_end_matches('/').to_string(),
    })
}

pub(crate) enum PooledHttpStream {
    Plain(TcpStream),
    Tls(Box<ClientTlsStream<TcpStream>>),
}

pub(crate) const HTTP_POOL_IDLE_TTL: Duration = Duration::from_secs(30);
pub(crate) const MAX_POOLED_HTTP_CONNS_PER_HOST: usize = 16;

type HttpPoolKey = (bool, String, u16);
type HttpPoolMap = HashMap<HttpPoolKey, Vec<(Instant, PooledHttpStream)>>;

pub(crate) fn phoenix_http_pool() -> &'static AsyncMutex<HttpPoolMap> {
    static POOL: OnceLock<AsyncMutex<HttpPoolMap>> = OnceLock::new();
    POOL.get_or_init(|| AsyncMutex::new(HashMap::new()))
}

pub(crate) async fn pop_pooled_http_stream(key: &HttpPoolKey) -> Option<PooledHttpStream> {
    let now = Instant::now();
    let mut guard = phoenix_http_pool().lock().await;
    let conns = guard.get_mut(key)?;
    while let Some((returned_at, stream)) = conns.pop() {
        if now.duration_since(returned_at) <= HTTP_POOL_IDLE_TTL {
            return Some(stream);
        }
    }
    None
}

pub(crate) async fn push_pooled_http_stream(key: HttpPoolKey, stream: PooledHttpStream) {
    let now = Instant::now();
    let mut guard = phoenix_http_pool().lock().await;
    let conns = guard.entry(key).or_default();
    conns.retain(|(returned_at, _)| now.duration_since(*returned_at) <= HTTP_POOL_IDLE_TTL);
    if conns.len() < MAX_POOLED_HTTP_CONNS_PER_HOST {
        conns.push((now, stream));
    }
}

pub(crate) fn is_retryable_keepalive_error(err: &AirlockError) -> bool {
    matches!(
        err,
        AirlockError::Io(io_err)
            if matches!(
                io_err.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::WriteZero
            )
    )
}

pub(crate) fn interleave_socket_addrs(
    addrs: Vec<std::net::SocketAddr>,
) -> Vec<std::net::SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        if addr.is_ipv4() {
            if !v4.contains(&addr) {
                v4.push(addr);
            }
        } else if !v6.contains(&addr) {
            v6.push(addr);
        }
    }
    let mut out = Vec::with_capacity((v4.len() + v6.len()).min(8));
    let mut i4 = v4.into_iter();
    let mut i6 = v6.into_iter();
    while out.len() < 8 {
        let mut progressed = false;
        if let Some(a) = i4.next() {
            out.push(a);
            progressed = true;
        }
        if out.len() < 8
            && let Some(a) = i6.next()
        {
            out.push(a);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    out
}

pub(crate) async fn connect_tcp_happy_eyeballs(
    connect_target: &str,
    timeout_dur: Duration,
) -> Result<TcpStream, AirlockError> {
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let resolved: Vec<std::net::SocketAddr> =
        tokio::time::timeout_at(deadline, tokio::net::lookup_host(connect_target))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP DNS lookup timeout"))??
            .collect();
    let candidates = interleave_socket_addrs(resolved);
    if candidates.is_empty() {
        return Err(AirlockError::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for {connect_target}"),
        )));
    }
    if candidates.len() == 1 {
        let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(candidates[0]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP connect timeout"))??;
        let _ = tcp.set_nodelay(true);
        return Ok(tcp);
    }

    // Staggered Happy Eyeballs connect: launch the first candidate immediately
    // and kick off each next candidate (interleaving IPv4/IPv6) after 150ms or
    // upon immediate failure so a blackholed IPv6 route never stalls IPv4.
    let mut set = tokio::task::JoinSet::new();
    let mut idx = 0usize;
    let mut last_err: Option<io::Error> = None;
    let stagger = Duration::from_millis(150);

    loop {
        if idx < candidates.len() && set.is_empty() {
            let addr = candidates[idx];
            idx += 1;
            set.spawn(async move { TcpStream::connect(addr).await });
        }
        if set.is_empty() {
            return Err(AirlockError::Io(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "HTTP connect timeout")
            })));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            set.abort_all();
            return Err(AirlockError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP connect timeout",
            )));
        }
        let wait_until = if idx < candidates.len() {
            (now + stagger).min(deadline)
        } else {
            deadline
        };
        match tokio::time::timeout_at(wait_until, set.join_next()).await {
            Ok(Some(Ok(Ok(tcp)))) => {
                set.abort_all();
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Ok(Some(Ok(Err(err)))) => {
                last_err = Some(err);
                if idx < candidates.len() {
                    let addr = candidates[idx];
                    idx += 1;
                    set.spawn(async move { TcpStream::connect(addr).await });
                }
            }
            Ok(Some(Err(_join_err))) => {}
            Ok(None) => {}
            Err(_elapsed) => {
                if idx < candidates.len() && tokio::time::Instant::now() < deadline {
                    let addr = candidates[idx];
                    idx += 1;
                    set.spawn(async move { TcpStream::connect(addr).await });
                } else {
                    set.abort_all();
                    return Err(AirlockError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP connect timeout",
                    )));
                }
            }
        }
    }
}

pub(crate) async fn connect_http_stream(
    https_connector: &TlsConnector,
    https: bool,
    host: &str,
    connect_target: &str,
    timeout_dur: Duration,
) -> Result<PooledHttpStream, AirlockError> {
    let tcp = connect_tcp_happy_eyeballs(connect_target, timeout_dur).await?;

    if https {
        let sni = ServerName::try_from(host.to_string())
            .map_err(|e| AirlockError::TlsConfig(e.to_string()))?;
        let tls = tokio::time::timeout(timeout_dur, https_connector.connect(sni, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))?
            .map_err(|e| AirlockError::TlsConfig(e.to_string()))?;
        Ok(PooledHttpStream::Tls(Box::new(tls)))
    } else {
        Ok(PooledHttpStream::Plain(tcp))
    }
}

pub(crate) fn is_idempotent_http_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HmacBodyMode {
    /// Raw body bytes appended directly to `{method}\n{full_path}\n{ts}\n{nonce}\n`
    /// (verified by Phoenix `MtaWebhookAuth`).
    Raw,
    /// Lowercase hex SHA-256 of body bytes appended to `{method}\n{full_path}\n{ts}\n{nonce}\n`
    /// (verified by `monarch::http::HmacReplayVerifier` on `mta-outbound` / `monarch`).
    Sha256Hex,
}

pub(crate) fn build_webhook_hmac_headers_with_mode(
    api_key: &str,
    method: &str,
    full_path: &str,
    body_bytes: &[u8],
    mode: HmacBodyMode,
) -> Result<String, AirlockError> {
    let trimmed_key = api_key.trim();
    if trimmed_key.is_empty() {
        return Ok(String::new());
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut nonce_raw = [0u8; 16];
    getrandom::fill(&mut nonce_raw).map_err(|_| {
        AirlockError::Io(io::Error::other(
            "OS CSPRNG unavailable while generating webhook HMAC nonce",
        ))
    })?;
    let nonce_hex = HEXLOWER.encode(&nonce_raw);
    let method_upper = method.to_ascii_uppercase();
    let sig = match mode {
        HmacBodyMode::Raw => {
            let prefix = format!("{method_upper}\n{full_path}\n{ts}\n{nonce_hex}\n");
            hmac_sha256_slices(api_key.as_bytes(), &[prefix.as_bytes(), body_bytes])
        }
        HmacBodyMode::Sha256Hex => {
            let body_hash_hex = HEXLOWER.encode(&sha256_bytes(body_bytes));
            let canonical =
                format!("{method_upper}\n{full_path}\n{ts}\n{nonce_hex}\n{body_hash_hex}");
            hmac_sha256_slices(trimmed_key.as_bytes(), &[canonical.as_bytes()])
        }
    };
    let sig_hex = HEXLOWER.encode(&sig);
    Ok(format!(
        "X-Elektrine-Timestamp: {ts}\r\n\
         X-Elektrine-Nonce: {nonce_hex}\r\n\
         X-Elektrine-Signature: {sig_hex}\r\n"
    ))
}

pub(crate) async fn http_json_request(
    https_connector: &TlsConnector,
    base_url: &str,
    method: &str,
    path: &str,
    api_key: &str,
    json_body: Option<&[u8]>,
    timeout_dur: Duration,
) -> Result<(u16, Zeroizing<Vec<u8>>), AirlockError> {
    http_json_request_with_hmac_mode(
        https_connector,
        base_url,
        method,
        path,
        api_key,
        json_body,
        timeout_dur,
        HmacBodyMode::Raw,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn http_json_request_with_hmac_mode(
    https_connector: &TlsConnector,
    base_url: &str,
    method: &str,
    path: &str,
    api_key: &str,
    json_body: Option<&[u8]>,
    timeout_dur: Duration,
    hmac_mode: HmacBodyMode,
) -> Result<(u16, Zeroizing<Vec<u8>>), AirlockError> {
    let parsed = parse_http_url(base_url)?;
    let full_path = format!("{}{}", parsed.base_path, path);
    let connect_target = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let body_slice = json_body.unwrap_or(b"");
    let host_hdr = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else {
        connect_target.clone()
    };

    let pool_key = (parsed.https, parsed.host.clone(), parsed.port);
    let idempotent = is_idempotent_http_method(method);
    let max_attempts = if idempotent { 2 } else { 1 };
    let conn_hdr = if idempotent { "keep-alive" } else { "close" };

    for attempt in 0..max_attempts {
        let hmac_headers = build_webhook_hmac_headers_with_mode(
            api_key, method, &full_path, body_slice, hmac_mode,
        )?;
        let req_head = if json_body.is_some() {
            format!(
                "{method} {full_path} HTTP/1.1\r\n\
                 Host: {host_hdr}\r\n\
                 User-Agent: Elektrine-MTA-Rust/1.0\r\n\
                 X-API-Key: {api_key}\r\n\
                 {hmac_headers}\
                 Content-Type: application/json\r\n\
                 Accept: application/json\r\n\
                 Content-Length: {}\r\n\
                 Connection: {conn_hdr}\r\n\r\n",
                body_slice.len()
            )
        } else {
            format!(
                "{method} {full_path} HTTP/1.1\r\n\
                 Host: {host_hdr}\r\n\
                 User-Agent: Elektrine-MTA-Rust/1.0\r\n\
                 X-API-Key: {api_key}\r\n\
                 {hmac_headers}\
                 Accept: application/json\r\n\
                 Connection: {conn_hdr}\r\n\r\n"
            )
        };
        let req_head = Zeroizing::new(req_head);

        let from_pool = if idempotent && attempt == 0 {
            pop_pooled_http_stream(&pool_key).await
        } else {
            None
        };
        let reused = from_pool.is_some();
        let mut stream = match from_pool {
            Some(s) => s,
            None => {
                connect_http_stream(
                    https_connector,
                    parsed.https,
                    &parsed.host,
                    &connect_target,
                    timeout_dur,
                )
                .await?
            }
        };

        let timeout_label = if parsed.https {
            "HTTPS response timeout"
        } else {
            "HTTP response timeout"
        };
        let io_res = tokio::time::timeout(timeout_dur, async {
            match &mut stream {
                PooledHttpStream::Plain(tcp) => {
                    write_and_read_http_response(tcp, req_head.as_bytes(), body_slice).await
                }
                PooledHttpStream::Tls(tls) => {
                    write_and_read_http_response(tls.as_mut(), req_head.as_bytes(), body_slice)
                        .await
                }
            }
        })
        .await
        .map_err(|_| AirlockError::Io(io::Error::new(io::ErrorKind::TimedOut, timeout_label)))?;

        match io_res {
            Ok((status, resp_body, can_keep_alive)) => {
                if idempotent && can_keep_alive {
                    push_pooled_http_stream(pool_key, stream).await;
                }
                return Ok((status, resp_body));
            }
            Err(err) if reused && idempotent && is_retryable_keepalive_error(&err) => {
                drop(stream);
                continue;
            }
            Err(err) => return Err(err),
        }
    }

    Err(AirlockError::Io(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "pooled HTTP keep-alive retry exhausted",
    )))
}

/// Sends an HTTP/HTTPS `POST` JSON request authenticated with a `Bearer` token
/// (used by dedicated `mta_relay` nodes to submit their enclave MX TLS CSR to
/// `/api/compute/:public_id/mx-tls/signcsr`).
pub async fn post_bearer_json(
    https_connector: &TlsConnector,
    full_url: &str,
    bearer_token: &str,
    json_body: &[u8],
    timeout_dur: Duration,
) -> Result<(u16, Zeroizing<Vec<u8>>), AirlockError> {
    let parsed = parse_http_url(full_url)?;
    let full_path = if parsed.base_path.is_empty() {
        "/".to_string()
    } else {
        parsed.base_path.clone()
    };
    let connect_target = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let host_hdr = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else {
        connect_target.clone()
    };

    let req_head = Zeroizing::new(format!(
        "POST {full_path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         User-Agent: Elektrine-MTA-Rust/1.0\r\n\
         Authorization: Bearer {}\r\n\
         Content-Type: application/json\r\n\
         Accept: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        bearer_token.trim(),
        json_body.len()
    ));

    let mut stream = connect_http_stream(
        https_connector,
        parsed.https,
        &parsed.host,
        &connect_target,
        timeout_dur,
    )
    .await?;

    let timeout_label = if parsed.https {
        "HTTPS response timeout"
    } else {
        "HTTP response timeout"
    };
    let (status, resp_body, _) = tokio::time::timeout(timeout_dur, async {
        match &mut stream {
            PooledHttpStream::Plain(tcp) => {
                write_and_read_http_response(tcp, req_head.as_bytes(), json_body).await
            }
            PooledHttpStream::Tls(tls) => {
                write_and_read_http_response(tls.as_mut(), req_head.as_bytes(), json_body).await
            }
        }
    })
    .await
    .map_err(|_| AirlockError::Io(io::Error::new(io::ErrorKind::TimedOut, timeout_label)))??;

    Ok((status, resp_body))
}

pub(crate) const MAX_HTTP_RESP_BODY: usize = 4 * 1_048_576;
pub(crate) const MAX_HTTP_HEADER_LINE: usize = 64 * 1024;
pub(crate) const MAX_HTTP_HEADER_LINES: usize = 512;

pub(crate) async fn read_bounded_http_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
    eof_msg: &'static str,
) -> Result<String, AirlockError> {
    buf.clear();
    let n = reader
        .take((max_len + 1) as u64)
        .read_until(b'\n', buf)
        .await?;
    if buf.len() > max_len || (n == max_len + 1 && !buf.ends_with(b"\n")) {
        zeroize_with_fence(buf);
        return Err(AirlockError::MessageTooLarge552);
    }
    if n == 0 || !buf.ends_with(b"\n") {
        zeroize_with_fence(buf);
        return Err(AirlockError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            eof_msg,
        )));
    }
    let line = std::str::from_utf8(buf)
        .map_err(|_| {
            AirlockError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-UTF-8 HTTP header/status line",
            ))
        })?
        .to_string();
    zeroize_with_fence(buf);
    Ok(line)
}

pub(crate) async fn write_and_read_http_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req_head: &[u8],
    body: &[u8],
) -> Result<(u16, Zeroizing<Vec<u8>>, bool), AirlockError> {
    write_and_read_http_response_bounded(stream, req_head, body, MAX_HTTP_RESP_BODY).await
}

pub(crate) async fn write_and_read_http_response_bounded<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req_head: &[u8],
    body: &[u8],
    max_resp_body: usize,
) -> Result<(u16, Zeroizing<Vec<u8>>, bool), AirlockError> {
    stream.write_all(req_head).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut line_buf = Vec::with_capacity(1024);
    let mut head_buf = Zeroizing::new(Vec::with_capacity(2048));
    let status_line = read_bounded_http_line(
        &mut reader,
        &mut line_buf,
        MAX_HTTP_HEADER_LINE,
        "empty or truncated HTTP status line",
    )
    .await?;
    head_buf.extend_from_slice(status_line.as_bytes());

    let mut header_count = 0usize;
    loop {
        let hdr_line = read_bounded_http_line(
            &mut reader,
            &mut line_buf,
            MAX_HTTP_HEADER_LINE,
            "truncated HTTP headers",
        )
        .await?;
        head_buf.extend_from_slice(hdr_line.as_bytes());
        if hdr_line == "\r\n" || hdr_line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADER_LINES {
            return Err(AirlockError::MessageTooLarge552);
        }
    }

    let mut hdr_slots = [httparse::EMPTY_HEADER; MAX_HTTP_HEADER_LINES];
    let mut resp = httparse::Response::new(&mut hdr_slots);
    match resp.parse(&head_buf) {
        Ok(httparse::Status::Complete(_)) => {}
        Err(httparse::Error::TooManyHeaders) => return Err(AirlockError::MessageTooLarge552),
        Ok(httparse::Status::Partial) | Err(_) => {
            return Err(AirlockError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP response head",
            )));
        }
    }

    let is_http_11 = resp.version == Some(1);
    let status_code = resp.code.ok_or_else(|| {
        AirlockError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP status line",
        ))
    })?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    for hdr in resp.headers {
        let k_low = hdr.name.trim().to_ascii_lowercase();
        let v_trim = std::str::from_utf8(hdr.value)
            .map_err(|_| {
                AirlockError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-UTF-8 HTTP header value",
                ))
            })?
            .trim();
        if k_low == "content-length" {
            if v_trim.is_empty() || !v_trim.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AirlockError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed Content-Length header",
                )));
            }
            let parsed_cl = v_trim
                .parse::<usize>()
                .map_err(|_| AirlockError::MessageTooLarge552)?;
            if let Some(prev) = content_length
                && prev != parsed_cl
            {
                return Err(AirlockError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "conflicting Content-Length headers",
                )));
            }
            content_length = Some(parsed_cl);
        } else if k_low == "transfer-encoding"
            && v_trim
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        } else if k_low == "connection" {
            for tok in v_trim.split(',').map(str::trim) {
                if tok.eq_ignore_ascii_case("close") {
                    connection_close = true;
                } else if tok.eq_ignore_ascii_case("keep-alive") {
                    connection_keep_alive = true;
                }
            }
        }
    }
    drop(head_buf);

    if chunked && content_length.is_some() {
        return Err(AirlockError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "conflicting Transfer-Encoding and Content-Length",
        )));
    }

    let mut resp_body = Zeroizing::new(Vec::new());
    let mut reader_empty = false;
    let framed_body = if chunked {
        loop {
            let size_line = read_bounded_http_line(
                &mut reader,
                &mut line_buf,
                MAX_HTTP_HEADER_LINE,
                "truncated HTTP chunked body before terminating 0 chunk",
            )
            .await?;
            let line_no_eol = size_line.trim_end_matches(['\r', '\n']);
            let size_token = line_no_eol
                .split(';')
                .next()
                .unwrap_or("")
                .trim_end_matches([' ', '\t']);
            if size_token.is_empty() || !size_token.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(AirlockError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed HTTP chunk size",
                )));
            }
            let chunk_len = usize::from_str_radix(size_token, 16)
                .map_err(|_| AirlockError::MessageTooLarge552)?;
            if chunk_len == 0 {
                let mut trailer_count = 0usize;
                loop {
                    let trailer_line = read_bounded_http_line(
                        &mut reader,
                        &mut line_buf,
                        MAX_HTTP_HEADER_LINE,
                        "truncated HTTP chunked trailers before terminating CRLF",
                    )
                    .await?;
                    if trailer_line == "\r\n" || trailer_line == "\n" {
                        break;
                    }
                    trailer_count += 1;
                    if trailer_count > MAX_HTTP_HEADER_LINES {
                        return Err(AirlockError::MessageTooLarge552);
                    }
                }
                break;
            }
            if chunk_len > max_resp_body
                || resp_body.len().saturating_add(chunk_len) > max_resp_body
            {
                return Err(AirlockError::MessageTooLarge552);
            }
            let cur = resp_body.len();
            resp_body.resize(cur + chunk_len, 0);
            reader
                .read_exact(&mut resp_body[cur..cur + chunk_len])
                .await?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
            if crlf != *b"\r\n" {
                return Err(AirlockError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing CRLF after HTTP chunk data",
                )));
            }
        }
        reader_empty = reader.buffer().is_empty();
        true
    } else if let Some(cl) = content_length {
        if cl > max_resp_body {
            return Err(AirlockError::MessageTooLarge552);
        }
        if cl > 0 {
            resp_body.resize(cl, 0);
            reader.read_exact(&mut resp_body[..]).await?;
        }
        reader_empty = reader.buffer().is_empty();
        true
    } else {
        reader
            .take((max_resp_body + 1) as u64)
            .read_to_end(&mut resp_body)
            .await?;
        if resp_body.len() > max_resp_body {
            return Err(AirlockError::MessageTooLarge552);
        }
        false
    };

    let can_keep_alive =
        framed_body && !connection_close && (is_http_11 || connection_keep_alive) && reader_empty;
    Ok((status_code, resp_body, can_keep_alive))
}
