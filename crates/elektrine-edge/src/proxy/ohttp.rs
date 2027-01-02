use super::*;

/// RFC 9458 Blind OHTTP Relay (`POST /ohttp/relay`).
///
/// Validates `Content-Type: message/ohttp-req`, reads a bounded body without
/// EVER attempting to decrypt it, strips all client IP / identifying headers,
/// forwards the opaque encapsulated request bytes to `state.ohttp_gateway_url`
/// over HTTPS (`state.tls_connector`), and returns the gateway's opaque
/// `message/ohttp-res` bytes verbatim with CORS headers.
pub(super) async fn handle_ohttp_relay_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer_ip: IpAddr,
    state: &EdgeProxyState,
    head: &ParsedHttpHead,
    leftover: Vec<u8>,
) -> Result<(), ()> {
    // H-25: Enforce per-source_token rate limit on `/ohttp/relay` so attackers
    // cannot use the blind relay as an unthrottled proxy/amplification channel.
    let (source_token, _) = resolve_source_token(peer_ip, &head.headers, state);
    let now = AtomineEdgeGate::unix_now();
    if !state.rate_limiter.check_and_increment(
        RL_RULE_OHTTP_RELAY,
        "_edge/ohttp/relay",
        &source_token,
        now,
        60,
        state.ohttp_rate_limit_per_min,
    ) {
        let err = b"Too Many Requests\n";
        state.metrics.record_response(429, err.len());
        return write_ohttp_cors_response(stream, 429, "text/plain", err, "POST, OPTIONS").await;
    }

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

pub(super) fn split_url_base_path(url: &str) -> Result<(&str, &str, &str), EdgeProxyError> {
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

pub(super) fn normalize_authority_host(authority: &str) -> String {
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

pub(super) fn is_allowed_default_ohttp_authority(inner_authority: &str, default_upstream: &str) -> bool {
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

#[cfg(test)]
pub(super) async fn handle_ohttp_request(
    state: &EdgeProxyState,
    peer_ip: IpAddr,
    outer_headers: &[(String, String)],
    source_token: &str,
    enc_req: &[u8],
) -> (u16, &'static str, Vec<u8>) {
    handle_ohttp_request_with_sni(state, peer_ip, outer_headers, source_token, enc_req, None).await
}

pub(super) async fn handle_ohttp_request_with_sni(
    state: &EdgeProxyState,
    peer_ip: IpAddr,
    outer_headers: &[(String, String)],
    source_token: &str,
    enc_req: &[u8],
    negotiated_sni: Option<&str>,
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
                                        None,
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
        let proxied_external =
            negotiated_sni.is_some() || is_proxied_external_request(outer_headers);
        let loopback_unconfigured =
            state.site_token.is_none() && peer_ip.is_loopback() && !proxied_external;
        let token_authed = has_valid_site_bearer_token(&inner.headers, state.site_token.as_ref())
            || has_valid_site_bearer_token(outer_headers, state.site_token.as_ref());
        if !loopback_unconfigured && !token_authed {
            let err = br#"{"error":"unfurl_forbidden"}"#;
            state.metrics.record_response(403, err.len());
            BhttpResponse {
                status: 403,
                headers: vec![
                    ("content-type".to_string(), "application/json".to_string()),
                    ("cache-control".to_string(), "no-store".to_string()),
                ],
                body: err.to_vec(),
            }
        } else if !state.rate_limiter.check_and_increment(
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
        if matches!(origin.mode.as_str(), "blind_l4" | "pow_blind_l4") {
            state.metrics.record_host_response(&origin.host, 421, 20);
            BhttpResponse {
                status: 421,
                headers: vec![("content-type".to_string(), "text/plain".to_string())],
                body: b"Misdirected Request\n".to_vec(),
            }
        } else if origin.billing_paused && !origin.is_platform() {
            let body = b"503 Bandwidth Limit Reached\n".to_vec();
            state.metrics.record_host_response(&origin.host, 503, body.len());
            BhttpResponse {
                status: 503,
                headers: vec![
                    ("content-type".to_string(), "text/plain".to_string()),
                    ("cache-control".to_string(), "no-store".to_string()),
                ],
                body,
            }
        } else {
            let (blocked_resp, consumed_edge_auth) = evaluate_ohttp_origin_policy_and_gate(
                state,
                &origin,
                &rules_snapshot,
                &inner,
                source_token,
                now,
                false,
            )
            .await;

            if let Some(blocked_resp) = blocked_resp {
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
                    origin.origin_tls_spki_sha256.as_deref(),
                    &inner.method,
                    &inner.path,
                    forward_host,
                    &scrubbed,
                    &inner.body,
                )
                .await
                {
                    Ok(res) => {
                        if !origin.is_platform() {
                            let metered = (inner.body.len() as u64)
                                .saturating_add(res.body.len() as u64);
                            state
                                .metrics
                                .record_host_forwarded_bytes(&origin.host, metered);
                        }
                        res
                    }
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
                    Ok(res) => {
                        if !origin.is_platform() {
                            let metered = (inner.body.len() as u64)
                                .saturating_add(res.body.len() as u64);
                            state
                                .metrics
                                .record_host_forwarded_bytes(&origin.host, metered);
                        }
                        res
                    }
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
        let default_origin = OriginEntry {
            host: normalize_authority_host(&inner.authority),
            origin_type: "platform".to_string(),
            atomine_gate: true,
            ..OriginEntry::default()
        };
        let rules_snapshot = lookup_rules_for_host(&state.origins, &inner.authority);
        let (blocked_resp, consumed_edge_auth) = evaluate_ohttp_origin_policy_and_gate(
            state,
            &default_origin,
            &rules_snapshot,
            &inner,
            source_token,
            now,
            true,
        )
        .await;
        if let Some(blocked_resp) = blocked_resp {
            blocked_resp
        } else {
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

async fn evaluate_ohttp_origin_policy_and_gate(
    state: &EdgeProxyState,
    origin: &OriginEntry,
    rules_snapshot: &[EdgeRuleEntry],
    inner: &elektrine_core::ohttp::BhttpRequest,
    source_token: &str,
    now: u64,
    enforce_baseline_waf: bool,
) -> (Option<BhttpResponse>, bool) {
    if enforce_baseline_waf && has_suspicious_path_pattern(&inner.path) {
        return (
            Some(BhttpResponse {
                status: 403,
                headers: vec![("content-type".to_string(), "text/plain".to_string())],
                body: b"Forbidden\n".to_vec(),
            }),
            false,
        );
    }

    let waf_ctx = WafRequestContext {
        headers: &inner.headers,
        body: (!inner.body.is_empty()).then_some(inner.body.as_slice()),
        peer_intel: None,
        is_platform_origin: origin.is_platform(),
    };

    let (rule_blocked, force_gate, bypass_gate, rule_difficulty, rule_gate_mode) =
        if !rules_snapshot.is_empty() {
            match evaluate_rules_with_context(
                rules_snapshot,
                &state.rate_limiter,
                &inner.authority,
                &inner.method,
                &inner.path,
                source_token,
                now,
                Some(&waf_ctx),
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
                    None,
                    None,
                ),
                RuleOutcome::Deny { status, message, .. } => (
                    Some(BhttpResponse {
                        status,
                        headers: vec![("content-type".to_string(), "text/plain".to_string())],
                        body: message.as_bytes().to_vec(),
                    }),
                    false,
                    false,
                    None,
                    None,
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
                    None,
                    None,
                ),
                RuleOutcome::Allow {
                    force_atomine_gate,
                    bypass_atomine_gate,
                    atomine_difficulty,
                    atomine_mode,
                    ..
                } => (
                    None,
                    force_atomine_gate,
                    bypass_atomine_gate,
                    atomine_difficulty,
                    atomine_mode,
                ),
            }
        } else {
            (None, false, false, None, None)
        };

    if rule_blocked.is_some() {
        return (rule_blocked, false);
    }

    let mut consumed_edge_auth = false;
    let gate_blocked = if matches!(origin.origin_type.as_str(), "public" | "platform")
        && state.atomine_gate_enabled
        && (origin.atomine_gate || force_gate)
        && !is_atomine_exempt_for_origin(
            origin,
            &inner.method,
            &inner.path,
            &inner.headers,
            bypass_gate,
        )
    {
        let ua = first_header(&inner.headers, "user-agent").unwrap_or("");
        let client_bind = if source_token.is_empty() {
            String::new()
        } else {
            format!("src:{source_token}")
        };
        let normalized_rule_diff = rule_difficulty.map(|d| {
            if state.atomine_gate.algorithm == crate::atomine::PowAlgorithm::Argon2id && d > 14 {
                (8 + d.saturating_sub(16) / 2).clamp(1, 12)
            } else {
                d
            }
        });
        let required_difficulty = normalized_rule_diff
            .map(|d| {
                d.max(state.atomine_gate.difficulty)
                    .clamp(1, state.atomine_gate.algorithm.max_difficulty())
            })
            .unwrap_or(state.atomine_gate.difficulty);
        match evaluate_atomine_gate(
            state,
            &inner.authority,
            &inner.method,
            &inner.path,
            ua,
            &client_bind,
            &inner.headers,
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
            AtomineGateVerdict::Challenge { .. } => {
                state
                    .metrics
                    .atomine_blocked
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let hdrs = vec![
                    ("content-type".to_string(), "text/plain".to_string()),
                    ("cache-control".to_string(), "no-store".to_string()),
                ];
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

    (gate_blocked, consumed_edge_auth)
}

pub(super) async fn read_bounded_upstream_response<R: AsyncRead + Unpin>(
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

pub(super) fn is_safe_http1_request_line_parts(method: &str, path: &str, host_header: &str) -> bool {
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

pub(super) fn is_hop_by_hop_or_framing_header(name: &str) -> bool {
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
pub(super) async fn dial_public_and_forward_bhttp(
    state: &EdgeProxyState,
    tls: &TlsConnector,
    scheme: &str,
    host: &str,
    port: u16,
    sni_host: &str,
    expected_spki_sha256: Option<&str>,
    method: &str,
    path: &str,
    authority: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<BhttpResponse, EdgeProxyError> {
    if !is_safe_http1_request_line_parts(method, path, authority) {
        return Err(EdgeProxyError);
    }
    let mut upstream = connect_public_upstream(
        state,
        tls,
        scheme,
        host,
        port,
        sni_host,
        expected_spki_sha256,
    )
    .await?;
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
