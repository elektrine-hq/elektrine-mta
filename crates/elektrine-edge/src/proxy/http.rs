use super::*;

pub(super) fn scrub_upstream_request_headers(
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
            || lower == "expect"
            || lower == "x-forwarded-proto"
            || lower == "x-forwarded-port"
            || lower == "x-elektrine-edge-proxy"
            || lower == "x-elektrine-origin-auth"
            || lower == EDGE_SPLIT_TAG_HEADER
            || lower == EDGE_SPLIT_TAG_AUTH_HEADER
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

pub(super) fn prepare_ohttp_upstream_headers(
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
pub(super) fn build_upstream_request_head(
    method: &str,
    path: &str,
    forward_host: &str,
    headers: &[(String, String)],
    request_rewrites: &[(String, String)],
    strip_client_ip: bool,
    mark_edge_proxy: bool,
    strip_fingerprint_headers: bool,
    is_ws_upgrade: bool,
    edge_source: Option<(&str, &str)>,
    origin_auth: Option<&str>,
) -> String {
    build_upstream_request_head_with_ka(
        method,
        path,
        forward_host,
        headers,
        request_rewrites,
        strip_client_ip,
        mark_edge_proxy,
        strip_fingerprint_headers,
        is_ws_upgrade,
        false,
        edge_source,
        origin_auth,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_upstream_request_head_with_ka(
    method: &str,
    path: &str,
    forward_host: &str,
    headers: &[(String, String)],
    request_rewrites: &[(String, String)],
    strip_client_ip: bool,
    mark_edge_proxy: bool,
    strip_fingerprint_headers: bool,
    is_ws_upgrade: bool,
    keep_alive_upstream: bool,
    edge_source: Option<(&str, &str)>,
    origin_auth: Option<&str>,
) -> String {
    let safe_forward_host: std::borrow::Cow<'_, str> =
        if crate::config_sync::is_valid_rfc9110_host_header(forward_host) {
            std::borrow::Cow::Borrowed(forward_host)
        } else {
            // Defense-in-depth against CRLF/control-char injection into Host line:
            // truncate at the first control/whitespace/delimiter byte.
            let cleaned: String = forward_host
                .bytes()
                .take_while(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
                })
                .map(|b| b as char)
                .collect();
            std::borrow::Cow::Owned(cleaned)
        };
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: {safe_forward_host}\r\n");

    if is_ws_upgrade {
        out.push_str("Connection: Upgrade\r\n");
    } else if keep_alive_upstream {
        out.push_str("Connection: keep-alive\r\n");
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
        strip_fingerprint_headers,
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

pub(super) fn is_websocket_upgrade(headers: &[(String, String)]) -> bool {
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

pub(super) fn connection_nominated_headers(headers: &[(String, String)]) -> Vec<String> {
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

pub(super) fn parse_base_url(base_url: &str) -> Result<(&str, &str, u16), EdgeProxyError> {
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

pub(super) fn has_bare_cr_or_lf(buf: &[u8]) -> bool {
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\r' && buf.get(i + 1) != Some(&b'\n') {
            return true;
        }
        if b == b'\n' && (i == 0 || buf[i - 1] != b'\r') {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ValidatedUpstreamFraming {
    pub expected_cl: Option<usize>,
    pub has_chunked_te: bool,
}

/// Strict RFC 9112 upstream response header framing validation.
/// Rejects responses with:
/// - a `Connection` header nominating `transfer-encoding` or `content-length`
/// - both `Transfer-Encoding` and `Content-Length`
/// - malformed or unsupported `Transfer-Encoding` (anything other than canonical `chunked`)
/// - malformed `Content-Length` or multiple conflicting `Content-Length` headers
pub(super) fn validate_upstream_response_framing(
    headers: &[(String, String)],
) -> Result<ValidatedUpstreamFraming, ()> {
    let mut saw_te_header = false;
    let mut te_tokens: Vec<String> = Vec::new();
    let mut expected_cl: Option<usize> = None;

    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',') {
                let lower = tok.trim().to_ascii_lowercase();
                if lower == "transfer-encoding" || lower == "content-length" {
                    return Err(());
                }
            }
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            saw_te_header = true;
            for tok in v.split(',') {
                let trimmed = tok.trim();
                if trimmed.is_empty() {
                    return Err(());
                }
                te_tokens.push(trimmed.to_ascii_lowercase());
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            let trimmed = v.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let parsed = trimmed.parse::<usize>().map_err(|_| ())?;
            if let Some(prev) = expected_cl
                && prev != parsed
            {
                return Err(());
            }
            expected_cl = Some(parsed);
        }
    }

    if saw_te_header && expected_cl.is_some() {
        return Err(());
    }

    let has_chunked_te = if saw_te_header {
        if te_tokens.len() != 1 || te_tokens[0] != "chunked" {
            return Err(());
        }
        true
    } else {
        false
    };

    Ok(ValidatedUpstreamFraming {
        expected_cl,
        has_chunked_te,
    })
}

pub(super) fn parse_http_response(raw: &[u8]) -> Result<BhttpResponse, ()> {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(());
    };
    let header_end = split + 4;
    if has_bare_cr_or_lf(&raw[..header_end]) {
        return Err(());
    }
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers_buf);
    let httparse::Status::Complete(header_len) = resp.parse(&raw[..header_end]).map_err(|_| ())? else {
        return Err(());
    };
    if header_len != header_end {
        return Err(());
    }
    let status = resp.code.unwrap_or(502);
    let raw_headers: Vec<(String, String)> = resp
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_string(),
                String::from_utf8_lossy(h.value).to_string(),
            )
        })
        .collect();
    let framing = validate_upstream_response_framing(&raw_headers)?;
    let headers: Vec<(String, String)> = raw_headers
        .into_iter()
        .filter_map(|(name, val)| {
            let lower = name.to_ascii_lowercase();
            if lower == "transfer-encoding" || lower == "set-cookie" {
                return None;
            }
            Some((lower, val))
        })
        .collect();

    let raw_body = &raw[header_len..];
    let body = if framing.has_chunked_te {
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

pub(super) fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, ()> {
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

pub(super) fn buf_contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.iter().zip(needle_lower).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

pub(super) async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_bytes: usize,
    read_timeout: Duration,
) -> Result<(ParsedHttpHead, Vec<u8>), ()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + read_timeout;

    loop {
        if let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_end = split + 4;
            if has_bare_cr_or_lf(&buf[..header_end]) {
                return Err(());
            }
            let mut hdrs = [httparse::EMPTY_HEADER; 100];
            let mut req = httparse::Request::new(&mut hdrs);
            let httparse::Status::Complete(parsed_len) =
                req.parse(&buf[..header_end]).map_err(|_| ())?
            else {
                return Err(());
            };
            if parsed_len != header_end {
                return Err(());
            }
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

        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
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

pub(super) async fn read_upstream_response_head(
    stream: &mut UpstreamStream,
    max_bytes: usize,
    read_timeout: Duration,
) -> Result<(u16, String, Vec<(String, String)>, Vec<u8>), ()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + read_timeout;

    loop {
        if let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_end = split + 4;
            if has_bare_cr_or_lf(&buf[..header_end]) {
                return Err(());
            }
            let mut hdrs = [httparse::EMPTY_HEADER; 100];
            let mut resp = httparse::Response::new(&mut hdrs);
            let httparse::Status::Complete(parsed_len) =
                resp.parse(&buf[..header_end]).map_err(|_| ())?
            else {
                return Err(());
            };
            if parsed_len != header_end {
                return Err(());
            }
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

        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 || buf.len() + n > max_bytes {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

pub(super) async fn read_bounded_body<S: AsyncRead + Unpin>(
    stream: &mut S,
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
    let deadline = tokio::time::Instant::now() + CLIENT_HEAD_TIMEOUT;
    while body.len() < content_len {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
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

pub(super) fn first_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(super) fn join_headers(headers: &[(String, String)], name: &str, sep: &str) -> String {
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

pub(super) fn extract_query_param(path_with_query: &str, key: &str) -> Option<String> {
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

pub(super) fn default_reason(status: u16) -> &'static str {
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

pub(super) async fn write_http_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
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

pub(super) async fn write_ohttp_cors_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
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

pub(super) async fn write_ohttp_preflight_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    allow_methods: &str,
) -> Result<(), ()> {
    let head = format!(
        "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: {allow_methods}\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Max-Age: 86400\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())
}
