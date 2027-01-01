use super::*;

/// Recognized OpenGraph / social link-preview unfurler User-Agent tokens.
/// Requests matching these on credential-less GET/HEAD receive a rate-limited,
/// cached `<head>`-only OpenGraph response (or `image/*` preview asset) behind
/// Atomine Gate without exposing full HTML bodies, scripts, APIs, or cookies.
pub(super) const LINK_PREVIEW_BOT_UA_TOKENS: &[&str] = &[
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
    "signal",
    "beeper",
    "simplex",
    "conversations",
    "gajim",
    "dino",
    "cheogram",
    "monal",
    "elektrine-linkpreview",
    "opengraph",
    "metatags",
    "socialsharepreview",
    "heymeta",
    "microlink",
    "linkpreview",
    "unfurl",
    "previewbot",
];

/// Recognized search engine SEO crawler User-Agent tokens allowed to fetch
/// full public HTML/assets past the default Atomine PoW gate on credential-less
/// GET/HEAD requests (bounded by a dedicated per-visitor rate limit).
/// AI training/scraping bots are explicitly excluded even when their UA shares
/// a prefix (such as `Applebot-Extended` or `Google-Extended`).
pub(super) const SEO_CRAWLER_UA_TOKENS: &[&str] = &[
    "googlebot",
    "google-inspectiontool",
    "storebot-google",
    "apis-google",
    "adsbot-google",
    "mediapartners-google",
    "bingbot",
    "msnbot",
    "adidxbot",
    "duckduckbot",
    "applebot",
    "yandexbot",
    "yandexmobilebot",
    "yandeximages",
    "baiduspider",
    "slurp",
    "qwantbot",
    "qwantify",
    "mojeekbot",
    "seznambot",
    "yeti/",
    "sogou",
    "kagibot",
    "teoma",
    "marginalia",
    "wiby",
    "rakebot",
];

pub(super) const SEO_EXCLUDED_AI_UA_TOKENS: &[&str] = &[
    "applebot-extended",
    "google-extended",
    "gptbot",
    "oai-searchbot",
    "chatgpt-user",
    "claudebot",
    "claude-web",
    "anthropic-ai",
    "ccbot",
    "bytespider",
    "exasearchbot",
    "meta-externalagent",
    "amazonbot",
    "perplexitybot",
    "diffbot",
    "omgilibot",
    "cohere-ai",
    "petalbot",
    "imagesiftbot",
    "youbot",
    "timpibot",
    "velenpublicwebcrawler",
    "webzio-extended",
    "turnitinbot",
    "img2dataset",
    "scrapy",
    "dataforseobot",
];

/// An IPv4 or IPv6 CIDR prefix used to verify crawler source IPs before
/// granting any SEO crawler exemption from Atomine PoW.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((ip_str, len_str)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_str.trim().parse().ok()?;
            let prefix_len: u8 = len_str.trim().parse().ok()?;
            let max_bits = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix_len > max_bits {
                return None;
            }
            Some(Self {
                network: ip,
                prefix_len,
            })
        } else {
            let ip: IpAddr = trimmed.parse().ok()?;
            let prefix_len = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Some(Self {
                network: ip,
                prefix_len,
            })
        }
    }

    pub fn parse_list(csv: &str) -> Vec<Self> {
        csv.split(',')
            .filter_map(Self::parse)
            .collect()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - u32::from(self.prefix_len));
                (u32::from(net) & mask) == (u32::from(cand) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - u32::from(self.prefix_len));
                (u128::from(net) & mask) == (u128::from(cand) & mask)
            }
            (IpAddr::V4(net), IpAddr::V6(cand)) => cand
                .to_ipv4_mapped()
                .is_some_and(|v4| Self {
                    network: IpAddr::V4(net),
                    prefix_len: self.prefix_len,
                }
                .contains(IpAddr::V4(v4))),
            (IpAddr::V6(net), IpAddr::V4(cand)) => net
                .to_ipv4_mapped()
                .is_some_and(|v4| {
                    let v4_prefix = self.prefix_len.saturating_sub(96).min(32);
                    Self {
                        network: IpAddr::V4(v4),
                        prefix_len: v4_prefix,
                    }
                    .contains(IpAddr::V4(cand))
                }),
        }
    }
}

/// Checks whether a request comes from an explicitly configured, verified
/// crawler IP/CIDR allowlist AND matches a recognized search-engine crawler
/// User-Agent (without credentials or AI-training bot tokens).
///
/// Requests are NEVER exempted from Atomine PoW solely by matching a
/// `User-Agent` substring: if `verified_cidrs` is empty, or if `peer_ip` is
/// a loopback reverse-proxy hop carrying external forwarded headers, this
/// returns `false`.
pub(super) fn is_verified_seo_crawler_request(
    peer_ip: IpAddr,
    method: &str,
    headers: &[(String, String)],
    verified_cidrs: &[IpCidr],
) -> bool {
    if verified_cidrs.is_empty() {
        return false;
    }
    if peer_ip.is_loopback() && is_proxied_external_request(headers) {
        return false;
    }
    if !verified_cidrs.iter().any(|cidr| cidr.contains(peer_ip)) {
        return false;
    }
    is_seo_crawler_request(method, headers)
}

pub(super) fn is_seo_crawler_request(method: &str, headers: &[(String, String)]) -> bool {
    if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")) {
        return false;
    }
    if headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("cookie")
            || k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("sec-fetch-user")
            || k.eq_ignore_ascii_case("upgrade")
    }) {
        return false;
    }
    let Some(ua) = first_header(headers, "user-agent") else {
        return false;
    };
    let ua_lower = ua.to_ascii_lowercase();
    if SEO_EXCLUDED_AI_UA_TOKENS
        .iter()
        .any(|tok| ua_lower.contains(tok))
    {
        return false;
    }
    SEO_CRAWLER_UA_TOKENS
        .iter()
        .any(|tok| ua_lower.contains(tok))
}

pub(super) fn is_link_preview_bot_request(method: &str, headers: &[(String, String)]) -> bool {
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
pub(super) async fn handle_link_preview_bot_request<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    state: &EdgeProxyState,
    origin: &OriginEntry,
    host: &str,
    head: &ParsedHttpHead,
    rewrites: &HeaderRewrites,
    source_token: &str,
    per_visitor_source: bool,
    now: u64,
) -> Result<(), ()> {
    let metric_host = origin.host.as_str();
    let is_platform = origin.is_platform();
    let allowed_global = state.rate_limiter.check_and_increment(
        RL_RULE_LINK_PREVIEW_BOT_GLOBAL,
        "__link_preview__",
        source_token,
        now,
        60,
        DEFAULT_LINK_PREVIEW_RATE_LIMIT_PER_MIN,
    );
    let allowed_origin = allowed_global
        && state.rate_limiter.check_and_increment(
            RL_RULE_LINK_PREVIEW_BOT,
            metric_host,
            source_token,
            now,
            60,
            DEFAULT_LINK_PREVIEW_RATE_LIMIT_PER_MIN,
        );
    if !allowed_origin {
        state.metrics.record_host_mitigation(metric_host, "rate_limit");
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
        return write_cached_response(
            client,
            state,
            host,
            metric_host,
            is_platform,
            &head.method,
            hit,
            rewrites,
            "HIT",
        )
        .await;
    }

    let forward_host = if origin.origin_type == "public" {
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
        matches!(origin.origin_type.as_str(), "public" | "platform"),
        origin.origin_type == "platform",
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
                return write_cached_response(
                    client,
                    state,
                    host,
                    metric_host,
                    is_platform,
                    &head.method,
                    stale,
                    rewrites,
                    "STALE",
                )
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
            return write_cached_response(
                client,
                state,
                host,
                metric_host,
                is_platform,
                &head.method,
                stale,
                rewrites,
                "STALE",
            )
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
            return write_cached_response(
                client,
                state,
                host,
                metric_host,
                is_platform,
                &head.method,
                stale,
                rewrites,
                "STALE",
            )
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
                host,
                metric_host,
                is_platform,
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
        state.metrics.record_host_response(metric_host, status, msg.len());
        return write_http_response(client, status, "text/plain", msg).await;
    }

    if status >= 500 {
        if state.cache_enabled
            && let Some(stale) = state.cache.get_stale(&cache_key)
        {
            return write_cached_response(
                client,
                state,
                host,
                metric_host,
                is_platform,
                &head.method,
                stale,
                rewrites,
                "STALE",
            )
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
            host,
            metric_host,
            is_platform,
            200,
            "OK",
            &preview_headers,
            &rewrites.response,
            state.cache_enabled.then_some("MISS"),
            out_body,
        )
        .await;
    }

    // M-24: Exclude SVG (`image/svg+xml` or any svg subtype) from raw preview
    // passthrough so active SVG scripts cannot bypass Atomine Gate.
    if bare_ct.starts_with("image/") && bare_ct != "image/svg+xml" && !bare_ct.contains("svg") {
        if !content_encoding.is_empty() && content_encoding != "identity" {
            state.metrics.record_host_response(metric_host, 502, 12);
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
            state.metrics.record_host_response(metric_host, 413, 18);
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
            host,
            metric_host,
            is_platform,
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

pub(super) async fn read_bounded_preview_body(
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
