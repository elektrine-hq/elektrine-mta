use super::*;
use chacha20poly1305::aead::Payload as AeadPayload;
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
#[cfg(test)]
pub(crate) use monarch::http::write_raw_response_with_timeout;
use monarch::http::{
    HTTP_REQUEST_READ_TIMEOUT, HttpHeadOutcome, MAX_ORACLE_HTTP_BODY_BYTES, read_bounded_http_body,
    read_http_head, write_json_response, write_raw_response,
};
use rsa::traits::PublicKeyParts;

pub(crate) const DKIM_SEAL_MAGIC: &[u8; 8] = b"ELKDKM01";
const DKIM_SEAL_AAD_PREFIX: &[u8] = b"elektrine-dkim-seal-v1:";

pub(crate) fn resolve_dkim_seal_key_from_env() -> Option<Zeroizing<[u8; 32]>> {
    let raw = std::env::var("ELEKTRINE_DKIM_SEAL_KEY_HEX")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("ELEKTRINE_STATE_SEAL_KEY_HEX")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })?;
    let bytes = data_encoding::HEXLOWER_PERMISSIVE
        .decode(raw.trim().as_bytes())
        .ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Zeroizing::new(arr))
}

pub(crate) fn seal_dkim_record(
    seal_key: &[u8; 32],
    domain: &str,
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| io::Error::other(format!("DKIM seal nonce RNG error: {e}")))?;

    let mut aad = Vec::with_capacity(DKIM_SEAL_AAD_PREFIX.len() + domain.len());
    aad.extend_from_slice(DKIM_SEAL_AAD_PREFIX);
    aad.extend_from_slice(domain.as_bytes());

    let cipher = XChaCha20Poly1305::new(seal_key.into());
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            AeadPayload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| io::Error::other("DKIM seal encryption failed"))?;

    let mut out = Vec::with_capacity(DKIM_SEAL_MAGIC.len() + nonce_bytes.len() + ct.len());
    out.extend_from_slice(DKIM_SEAL_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub(crate) fn unseal_dkim_record(
    seal_key: &[u8; 32],
    domain: &str,
    blob: &[u8],
) -> io::Result<Zeroizing<Vec<u8>>> {
    if blob.len() < DKIM_SEAL_MAGIC.len() + 24 + 16 || &blob[..8] != DKIM_SEAL_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sealed DKIM envelope header",
        ));
    }
    let nonce_arr: [u8; 24] = blob[8..32]
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid DKIM seal nonce"))?;
    let ct = &blob[32..];

    let mut aad = Vec::with_capacity(DKIM_SEAL_AAD_PREFIX.len() + domain.len());
    aad.extend_from_slice(DKIM_SEAL_AAD_PREFIX);
    aad.extend_from_slice(domain.as_bytes());

    let cipher = XChaCha20Poly1305::new(seal_key.into());
    let nonce = XNonce::from(nonce_arr);
    let pt = cipher
        .decrypt(&nonce, AeadPayload { msg: ct, aad: &aad })
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DKIM unseal auth failed"))?;
    Ok(Zeroizing::new(pt))
}

pub(crate) async fn handle_http_connection(
    stream: TcpStream,
    srv: Arc<PhoenixOutboundServer>,
) -> io::Result<()> {
    let peer_kind = match stream.peer_addr().map(|a| a.ip()) {
        Ok(ip) if ip.is_loopback() => ControlPeerKind::LoopbackOrUnix,
        Ok(ip) if peer_is_netbird_cgnat(ip) => ControlPeerKind::NetbirdMesh,
        _ => ControlPeerKind::Remote,
    };
    handle_http_stream(stream, peer_kind, srv).await
}

pub(crate) async fn handle_http_stream<S>(
    stream: S,
    peer_kind: ControlPeerKind,
    srv: Arc<PhoenixOutboundServer>,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut req_line_bytes = Vec::with_capacity(512);
    let mut line_bytes = Zeroizing::new(Vec::with_capacity(512));
    let mut head_buf = Zeroizing::new(Vec::with_capacity(2048));
    let mut conn_authenticated = false;

    loop {
        let head = match read_http_head(
            &mut reader,
            &mut req_line_bytes,
            &mut line_bytes,
            &mut head_buf,
            conn_authenticated,
        )
        .await?
        {
            HttpHeadOutcome::EofOrTimeout => return Ok(()),
            HttpHeadOutcome::HeadTooLargeOrTooMany => {
                write_json_response(
                    &mut write_half,
                    431,
                    &json!({"success": false, "error": "request header fields too large"}),
                    false,
                )
                .await?;
                return Ok(());
            }
            HttpHeadOutcome::InvalidFraming => {
                write_json_response(
                    &mut write_half,
                    400,
                    &json!({"success": false, "error": "invalid HTTP framing"}),
                    false,
                )
                .await?;
                return Ok(());
            }
            HttpHeadOutcome::Parsed(p) => p,
        };
        let method = head.method.clone();
        let path = head.raw_target.split('?').next().unwrap_or("/").to_string();
        let content_length = head.content_length;
        let keep_alive = !head.client_wants_close;

        // HIGH-6: Unauthenticated /health always closes the connection so peers
        // cannot exhaust http_semaphore via persistent keep-alive loops.
        if method == "GET" && path == "/health" {
            write_json_response(&mut write_half, 200, &json!({"ok": true}), false).await?;
            return Ok(());
        }

        srv.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

        let Some((hmac_verifier, peer_is_control)) = srv.resolve_hmac_verifier_for_request(
            &path,
            peer_kind,
            head.api_key_hdr.as_deref().map(String::as_str),
        ) else {
            srv.metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            write_json_response(
                &mut write_half,
                401,
                &json!({"success": false, "error": "unauthorized"}),
                false,
            )
            .await?;
            return Ok(());
        };

        if hmac_verifier.preflight_headers(&head).is_err() {
            srv.metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            write_json_response(
                &mut write_half,
                401,
                &json!({"success": false, "error": "unauthorized"}),
                false,
            )
            .await?;
            return Ok(());
        }

        // HIGH-5: Route-specific HTTP body caps so only POST /api/v1/send* may
        // carry up to 35 MiB while GET/DELETE reject any body and control routes
        // stay capped at 64 KiB.
        let max_body_bytes = match (method.as_str(), path.as_str()) {
            ("GET" | "DELETE" | "HEAD", _) => 0,
            ("POST", "/api/v1/send" | "/api/v1/send-sealed") if !srv.oracle_only => {
                MAX_HTTP_API_BODY_BYTES
            }
            ("PUT" | "POST", p) if p.starts_with("/api/v1/dkim/domains/") => {
                MAX_ORACLE_HTTP_BODY_BYTES
            }
            ("POST", p) if p.starts_with("/api/v1/blind/") || p.starts_with("/api/v1/oracle/") => {
                MAX_ORACLE_HTTP_BODY_BYTES
            }
            _ => MAX_ORACLE_HTTP_BODY_BYTES,
        };

        if content_length > max_body_bytes {
            write_json_response(
                &mut write_half,
                413,
                &json!({"success": false, "error": "payload too large"}),
                false,
            )
            .await?;
            return Ok(());
        }

        // HIGH-5: Enforce a global in-flight HTTP body byte budget across all
        // concurrent connections before reading into mlockall-pinned RAM.
        let body_budget_permit = if content_length > 0 {
            let need = u32::try_from(content_length).unwrap_or(u32::MAX);
            match srv
                .http_body_budget_semaphore
                .clone()
                .try_acquire_many_owned(need)
            {
                Ok(p) => Some(p),
                Err(_) => match tokio::time::timeout(
                    Duration::from_millis(250),
                    srv.http_body_budget_semaphore
                        .clone()
                        .acquire_many_owned(need),
                )
                .await
                {
                    Ok(Ok(p)) => Some(p),
                    _ => {
                        write_json_response(
                            &mut write_half,
                            503,
                            &json!({"success": false, "error": "memory budget busy"}),
                            false,
                        )
                        .await?;
                        return Ok(());
                    }
                },
            }
        } else {
            None
        };

        // HIGH-5: Read HTTP bodies incrementally in bounded 64 KiB chunks instead
        // of eagerly allocating vec![0u8; content_length] before reading a byte.
        let mut body =
            match read_bounded_http_body(&mut reader, content_length, HTTP_REQUEST_READ_TIMEOUT)
                .await?
            {
                Some(buf) => buf,
                None => return Ok(()),
            };

        if hmac_verifier.verify_and_record(&head, &body).is_err() {
            zeroize_with_fence(&mut *body);
            srv.metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            write_json_response(
                &mut write_half,
                401,
                &json!({"success": false, "error": "unauthorized"}),
                false,
            )
            .await?;
            return Ok(());
        }

        conn_authenticated = true;

        match (method.as_str(), path.as_str()) {
            ("GET", "/status") => {
                let uki_mount_status = elektrine_core::runtime_invariants::read_uki_mount_status();
                let clock_synced = is_kernel_clock_synced();
                let mut status_obj = json!({
                    "ok": true,
                    "role": "elektrine-mta-rust",
                    "started_at": srv.started_at_iso,
                    "seal_key": srv.seal_key_descriptor_json(),
                    "oracle_only": srv.oracle_only,
                    "clock_synced": clock_synced,
                    "uki_mount_status": uki_mount_status,
                });
                if !srv.oracle_only
                    && let Some(obj) = status_obj.as_object_mut()
                {
                    obj.insert("relay_hostname".into(), json!(srv.mx_hostname));
                    obj.insert(
                        "stealth_deferred_total".into(),
                        json!(srv.metrics.stealth_deferred_total.load(Ordering::Relaxed)),
                    );
                    obj.insert(
                        "stealth_cover_sent_total".into(),
                        json!(srv.metrics.stealth_cover_sent_total.load(Ordering::Relaxed)),
                    );
                    obj.insert(
                        "dns_errors_total".into(),
                        json!(srv.metrics.dns_errors_total.load(Ordering::Relaxed)),
                    );
                    obj.insert(
                        "consecutive_dns_errors".into(),
                        json!(srv.metrics.consecutive_dns_errors.load(Ordering::Relaxed)),
                    );
                    obj.insert(
                        "outbound_attestation".into(),
                        srv.attestation_identity.build_signed_attestation(),
                    );
                }
                srv.monarch.populate_status_fields(&mut status_obj);
                write_json_response(&mut write_half, 200, &status_obj, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/eval") => {
                let (status, resp_json) = srv.monarch.handle_eval(body).await;
                if status == 429 {
                    srv.metrics
                        .rate_limited_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/eval-r255") => {
                let (status, resp_json) = srv.monarch.handle_eval_r255(body).await;
                if status == 429 {
                    srv.metrics
                        .rate_limited_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/burner-encode") => {
                let (status, resp_json) = srv.monarch.handle_burner_encode(body);
                if status == 429 {
                    srv.metrics
                        .rate_limited_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/burner-decode") => {
                let (status, resp_json) = srv.monarch.handle_burner_decode(body);
                if status == 429 {
                    srv.metrics
                        .rate_limited_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/unseal") => {
                let (status, resp_json) = srv.monarch.handle_unseal(body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/retire-previous") => {
                let (status, resp_json) = srv.monarch.handle_retire_previous(body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/seal") => {
                let (status, resp_json) = srv.monarch.handle_seal(body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            (
                _,
                "/api/v1/blind/eval"
                | "/api/v1/blind/eval-r255"
                | "/api/v1/blind/burner-encode"
                | "/api/v1/blind/burner-decode"
                | "/api/v1/blind/unseal"
                | "/api/v1/blind/retire-previous"
                | "/api/v1/blind/seal",
            ) => {
                zeroize_with_fence(&mut *body);
                write_json_response(
                    &mut write_half,
                    405,
                    &json!({"error": "method not allowed"}),
                    keep_alive,
                )
                .await?;
            }
            ("GET", "/api/v1/seal-key") => {
                let seal_key = srv.current_seal_key();
                let mut payload = json!({
                    "ok": true,
                    "key_id": seal_key.key_id(),
                    "algorithm": "X25519-XChaCha20-Poly1305",
                    "public_key": BASE64.encode(seal_key.public_key_bytes()),
                    "ed25519_pub": BASE64.encode(seal_key.ed25519_public_key_bytes()),
                    "signature": BASE64.encode(seal_key.signature_bytes()),
                    "xwing_algorithm": OUTBOUND_XWING_SEAL_KEY_ALG,
                    "xwing_public_key": BASE64.encode(seal_key.xwing_public_key_bytes()),
                    "xwing_signature": BASE64.encode(seal_key.xwing_signature_bytes()),
                    "bundle_signature": BASE64.encode(seal_key.bundle_signature_bytes()),
                });
                if !srv.oracle_only
                    && let Some(obj) = payload.as_object_mut()
                {
                    if let Some(digest) = srv.attestation_identity.seal_key_sha256() {
                        obj.insert("seal_key_sha256".into(), json!(digest));
                    }
                    obj.insert(
                        "outbound_attestation".into(),
                        srv.attestation_identity.build_signed_attestation(),
                    );
                }
                write_json_response(&mut write_half, 200, &payload, keep_alive).await?;
            }
            ("GET", "/metrics") => {
                let uptime = srv.started_instant.elapsed().as_secs();
                let ring_depth = srv.deferral_ring.lock().await.items.len();
                let m = &srv.metrics;
                let clock_synced_val: u8 = u8::from(is_kernel_clock_synced());
                let prom = format!(
                    "# TYPE elektrine_http_api_requests_total counter\n\
                     elektrine_http_api_requests_total {}\n\
                     # TYPE elektrine_http_api_auth_failures_total counter\n\
                     elektrine_http_api_auth_failures_total {}\n\
                     # TYPE elektrine_http_api_rate_limited_total counter\n\
                     elektrine_http_api_rate_limited_total {}\n\
                     # TYPE elektrine_http_api_sent_ok_total counter\n\
                     elektrine_http_api_sent_ok_total {}\n\
                     # TYPE elektrine_http_api_sent_error_total counter\n\
                     elektrine_http_api_sent_error_total {}\n\
                     # TYPE elektrine_http_api_deferred_in_ram_total counter\n\
                     elektrine_http_api_deferred_in_ram_total {}\n\
                     # TYPE elektrine_http_api_stealth_deferred_total counter\n\
                     elektrine_http_api_stealth_deferred_total {}\n\
                     # TYPE elektrine_http_api_stealth_cover_sent_total counter\n\
                     elektrine_http_api_stealth_cover_sent_total {}\n\
                     # TYPE elektrine_http_api_deferral_ring_depth gauge\n\
                     elektrine_http_api_deferral_ring_depth {}\n\
                     # TYPE elektrine_http_api_deferral_dropped_total counter\n\
                     elektrine_http_api_deferral_dropped_total {}\n\
                     # TYPE elektrine_http_api_dkim_sync_ok_total counter\n\
                     elektrine_http_api_dkim_sync_ok_total {}\n\
                     # TYPE elektrine_http_api_dkim_sync_error_total counter\n\
                     elektrine_http_api_dkim_sync_error_total {}\n\
                     # TYPE elektrine_http_api_dkim_delete_ok_total counter\n\
                     elektrine_http_api_dkim_delete_ok_total {}\n\
                     # TYPE elektrine_http_api_dkim_delete_error_total counter\n\
                     elektrine_http_api_dkim_delete_error_total {}\n\
                     # TYPE elektrine_http_api_dns_errors_total counter\n\
                     elektrine_http_api_dns_errors_total {}\n\
                     # TYPE elektrine_http_api_consecutive_dns_errors gauge\n\
                     elektrine_http_api_consecutive_dns_errors {}\n\
                     # TYPE elektrine_clock_synced gauge\n\
                     elektrine_clock_synced {}\n\
                     # TYPE elektrine_http_api_uptime_seconds gauge\n\
                     elektrine_http_api_uptime_seconds {}\n",
                    m.requests_total.load(Ordering::Relaxed),
                    m.auth_failures_total.load(Ordering::Relaxed),
                    m.rate_limited_total.load(Ordering::Relaxed),
                    m.sent_ok_total.load(Ordering::Relaxed),
                    m.sent_error_total.load(Ordering::Relaxed),
                    m.deferred_in_ram_total.load(Ordering::Relaxed),
                    m.stealth_deferred_total.load(Ordering::Relaxed),
                    m.stealth_cover_sent_total.load(Ordering::Relaxed),
                    ring_depth,
                    m.deferral_dropped_total.load(Ordering::Relaxed),
                    m.dkim_sync_ok_total.load(Ordering::Relaxed),
                    m.dkim_sync_error_total.load(Ordering::Relaxed),
                    m.dkim_delete_ok_total.load(Ordering::Relaxed),
                    m.dkim_delete_error_total.load(Ordering::Relaxed),
                    m.dns_errors_total.load(Ordering::Relaxed),
                    m.consecutive_dns_errors.load(Ordering::Relaxed),
                    clock_synced_val,
                    uptime,
                );
                write_raw_response(
                    &mut write_half,
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    prom.as_bytes(),
                    keep_alive,
                )
                .await?;
            }
            ("POST", "/api/v1/send" | "/api/v1/send-sealed") => {
                if srv.oracle_only {
                    zeroize_with_fence(&mut *body);
                    drop(body_budget_permit);
                    write_json_response(
                        &mut write_half,
                        503,
                        &json!({"success": false, "error": "oracle_only_mode"}),
                        keep_alive,
                    )
                    .await?;
                } else {
                    match srv
                        .handle_send_or_sealed_request_with_permit(body, body_budget_permit)
                        .await
                    {
                        Ok(SendDispatchOutcome::Delivered {
                            message_id,
                            content_sha256,
                        }) => {
                            srv.metrics.sent_ok_total.fetch_add(1, Ordering::Relaxed);
                            let send_receipt =
                                srv.attestation_identity.sign_send_receipt_with_content(
                                    &message_id,
                                    content_sha256.as_deref(),
                                );
                            write_json_response(
                                &mut write_half,
                                200,
                                &json!({
                                    "success": true,
                                    "message_id": message_id,
                                    "relay_hostname": srv.mx_hostname,
                                    "send_receipt": send_receipt,
                                }),
                                keep_alive,
                            )
                            .await?;
                        }
                        Ok(SendDispatchOutcome::DeferredInRam {
                            message_id,
                            content_sha256,
                            stealth_window_ms,
                        }) => {
                            srv.metrics.sent_ok_total.fetch_add(1, Ordering::Relaxed);
                            let send_receipt =
                                srv.attestation_identity.sign_send_receipt_with_content(
                                    &message_id,
                                    content_sha256.as_deref(),
                                );
                            let mut resp = json!({
                                "ok": true,
                                "queued": true,
                                "deferred_in_ram": true,
                                "success": true,
                                "message_id": message_id,
                                "relay_hostname": srv.mx_hostname,
                                "send_receipt": send_receipt,
                            });
                            if let Some(window_ms) = stealth_window_ms
                                && let Some(obj) = resp.as_object_mut()
                            {
                                obj.insert("stealth_deferred".into(), json!(true));
                                obj.insert("stealth_window_ms".into(), json!(window_ms));
                            }
                            write_json_response(&mut write_half, 202, &resp, keep_alive).await?;
                        }
                        Err(SendHttpError::KeyRotated410) => {
                            srv.metrics.sent_error_total.fetch_add(1, Ordering::Relaxed);
                            write_json_response(
                                &mut write_half,
                                410,
                                &json!({
                                    "ok": false,
                                    "error": "ephemeral_key_rotated",
                                    "seal_key": srv.seal_key_descriptor_json(),
                                }),
                                keep_alive,
                            )
                            .await?;
                        }
                        Err(SendHttpError::Status(status, err_msg)) => {
                            srv.metrics.sent_error_total.fetch_add(1, Ordering::Relaxed);
                            write_json_response(
                                &mut write_half,
                                status,
                                &json!({"success": false, "error": err_msg}),
                                keep_alive,
                            )
                            .await?;
                        }
                    }
                }
            }
            (m, p) if p.starts_with("/api/v1/dkim/domains/") => {
                if srv.oracle_only {
                    zeroize_with_fence(&mut *body);
                    write_json_response(
                        &mut write_half,
                        503,
                        &json!({"error": "oracle_only_mode"}),
                        keep_alive,
                    )
                    .await?;
                    if !keep_alive {
                        return Ok(());
                    }
                    continue;
                }
                let rest = &p["/api/v1/dkim/domains/".len()..];
                if m == "POST"
                    && let Some(encoded_gen_dom) = rest.strip_suffix("/generate")
                {
                    let decoded_dom = percent_decode_str(encoded_gen_dom);
                    #[derive(Deserialize, Default)]
                    struct DkimGenerateReq {
                        selector: Option<String>,
                    }
                    let req_res: Result<DkimGenerateReq, _> = if body.is_empty() {
                        Ok(DkimGenerateReq::default())
                    } else {
                        serde_json::from_slice(&body)
                    };
                    zeroize_with_fence(&mut *body);
                    match req_res {
                        Ok(gen_req) => {
                            match srv
                                .generate_enclave_dkim_domain(
                                    &decoded_dom,
                                    gen_req.selector.as_deref(),
                                )
                                .await
                            {
                                Ok(dkim) => {
                                    srv.metrics
                                        .dkim_sync_ok_total
                                        .fetch_add(1, Ordering::Relaxed);
                                    write_json_response(
                                        &mut write_half,
                                        200,
                                        &json!({
                                            "ok": true,
                                            "domain": dkim.domain,
                                            "selector": dkim.selector,
                                            "host": format!("{}._domainkey.{}", dkim.selector, dkim.domain),
                                            "public_key": dkim.public_key_pem,
                                            "value": dkim.dns_txt_value,
                                            "enclave_generated": true,
                                            "sealed_at_rest": srv.has_dkim_seal_key(),
                                        }),
                                        keep_alive,
                                    )
                                    .await?;
                                }
                                Err(err) => {
                                    srv.metrics
                                        .dkim_sync_error_total
                                        .fetch_add(1, Ordering::Relaxed);
                                    let (status_code, msg) = match err {
                                        DkimDomainError::Forbidden(m) => (403, m),
                                        DkimDomainError::Invalid(m) => (422, m),
                                    };
                                    write_json_response(
                                        &mut write_half,
                                        status_code,
                                        &json!({"error": msg}),
                                        keep_alive,
                                    )
                                    .await?;
                                }
                            }
                        }
                        Err(e) => {
                            srv.metrics
                                .dkim_sync_error_total
                                .fetch_add(1, Ordering::Relaxed);
                            write_json_response(
                                &mut write_half,
                                400,
                                &json!({"error": format!("invalid DKIM generate JSON: {e}")}),
                                keep_alive,
                            )
                            .await?;
                        }
                    }
                    if !keep_alive {
                        return Ok(());
                    }
                    continue;
                }
                let encoded_dom = rest;
                let decoded_dom = percent_decode_str(encoded_dom);
                match m {
                    "GET" => match srv.get_dkim_domain(&decoded_dom).await {
                        Some(dkim) => {
                            write_json_response(
                                &mut write_half,
                                200,
                                &json!({
                                    "domain": dkim.domain,
                                    "selector": dkim.selector,
                                    "host": format!("{}._domainkey.{}", dkim.selector, dkim.domain),
                                    "public_key": dkim.public_key_pem,
                                    "value": dkim.dns_txt_value,
                                    "private_key": "[present]",
                                }),
                                keep_alive,
                            )
                            .await?;
                        }
                        None => {
                            write_json_response(
                                &mut write_half,
                                404,
                                &json!({"error": "domain DKIM key not found"}),
                                keep_alive,
                            )
                            .await?;
                        }
                    },
                    "PUT" => {
                        #[derive(Deserialize, Zeroize)]
                        struct DkimPutReq {
                            selector: String,
                            private_key: String,
                        }
                        match serde_json::from_slice::<DkimPutReq>(&body) {
                            Ok(mut put_req) => {
                                zeroize_with_fence(&mut *body);
                                let res = srv
                                    .upsert_dkim_domain(
                                        &decoded_dom,
                                        &put_req.selector,
                                        &put_req.private_key,
                                    )
                                    .await;
                                put_req.zeroize();
                                match res {
                                    Ok(dkim) => {
                                        srv.metrics
                                            .dkim_sync_ok_total
                                            .fetch_add(1, Ordering::Relaxed);
                                        write_json_response(
                                            &mut write_half,
                                            200,
                                            &json!({
                                                "ok": true,
                                                "domain": dkim.domain,
                                                "selector": dkim.selector,
                                                "host": format!("{}._domainkey.{}", dkim.selector, dkim.domain),
                                                "public_key": dkim.public_key_pem,
                                                "value": dkim.dns_txt_value,
                                            }),
                                            keep_alive,
                                        )
                                        .await?;
                                    }
                                    Err(err) => {
                                        srv.metrics
                                            .dkim_sync_error_total
                                            .fetch_add(1, Ordering::Relaxed);
                                        let (status_code, msg) = match err {
                                            DkimDomainError::Forbidden(m) => (403, m),
                                            DkimDomainError::Invalid(m) => (422, m),
                                        };
                                        write_json_response(
                                            &mut write_half,
                                            status_code,
                                            &json!({"error": msg}),
                                            keep_alive,
                                        )
                                        .await?;
                                    }
                                }
                            }
                            Err(e) => {
                                zeroize_with_fence(&mut *body);
                                srv.metrics
                                    .dkim_sync_error_total
                                    .fetch_add(1, Ordering::Relaxed);
                                write_json_response(
                                    &mut write_half,
                                    400,
                                    &json!({"error": format!("invalid DKIM JSON: {e}")}),
                                    keep_alive,
                                )
                                .await?;
                            }
                        }
                    }
                    "DELETE" => match srv.delete_dkim_domain(&decoded_dom).await {
                        Ok(_) => {
                            srv.metrics
                                .dkim_delete_ok_total
                                .fetch_add(1, Ordering::Relaxed);
                            write_json_response(
                                &mut write_half,
                                200,
                                &json!({"ok": true}),
                                keep_alive,
                            )
                            .await?;
                        }
                        Err(err) => {
                            srv.metrics
                                .dkim_delete_error_total
                                .fetch_add(1, Ordering::Relaxed);
                            let (status_code, msg) = match err {
                                DkimDomainError::Forbidden(m) => (403, m),
                                DkimDomainError::Invalid(m) => (400, m),
                            };
                            write_json_response(
                                &mut write_half,
                                status_code,
                                &json!({"error": msg}),
                                keep_alive,
                            )
                            .await?;
                        }
                    },
                    _ => {
                        write_json_response(
                            &mut write_half,
                            405,
                            &json!({"error": "method not allowed"}),
                            keep_alive,
                        )
                        .await?;
                    }
                }
            }
            _ => {
                zeroize_with_fence(&mut *body);
                write_json_response(
                    &mut write_half,
                    404,
                    &json!({"error": "not found"}),
                    keep_alive,
                )
                .await?;
            }
        }

        if !keep_alive {
            return Ok(());
        }
    }
}

#[derive(Serialize, Deserialize, Zeroize)]
pub(crate) struct PersistedDkimJson {
    pub(crate) selector: String,
    pub(crate) private_key: String,
}

pub fn parse_loaded_dkim_key(
    domain: &str,
    selector: &str,
    pem_bytes: &[u8],
) -> Result<LoadedDomainDkim, String> {
    let pem_str = std::str::from_utf8(pem_bytes)
        .map_err(|_| "DKIM private key must be valid UTF-8 PEM".to_string())?
        .trim();

    let priv_der = PrivateKeyDer::from_pem_slice(pem_str.as_bytes())
        .map_err(|e| format!("invalid RSA private key PEM: {e}"))?;
    let rsa_signing_key = RsaKey::<MailSha256>::from_key_der(priv_der)
        .map_err(|e| format!("failed to load RSA DKIM signing key: {e}"))?;

    let rsa_priv = RsaPrivateKey::from_pkcs1_pem(pem_str)
        .or_else(|_| RsaPrivateKey::from_pkcs8_pem(pem_str))
        .map_err(|e| format!("failed to parse RSA key for public key derivation: {e}"))?;

    // LOW-7: Enforce 2048-bit minimum RSA modulus for DKIM signing keys.
    if rsa_priv.size() < 256 {
        return Err(format!(
            "DKIM RSA private key must be at least 2048 bits (got {} bits)",
            rsa_priv.size() * 8
        ));
    }

    let spki_doc = rsa_priv
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| format!("failed to encode RSA SubjectPublicKeyInfo DER: {e}"))?;

    let spki_b64 = BASE64.encode(spki_doc.as_bytes());
    let mut pub_pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in spki_b64.as_bytes().chunks(64) {
        pub_pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pub_pem.push('\n');
    }
    pub_pem.push_str("-----END PUBLIC KEY-----");

    let dns_txt_value = format!("v=DKIM1; k=rsa; p={spki_b64}");

    Ok(LoadedDomainDkim::new(
        domain.to_ascii_lowercase(),
        selector.to_string(),
        rsa_signing_key,
        pub_pem,
        dns_txt_value,
    ))
}

#[allow(dead_code)]
pub(crate) fn persist_dkim_key_on_disk(
    base_dir: &Path,
    domain: &str,
    selector: &str,
    private_key_pem: &str,
    seal_key: Option<&[u8; 32]>,
) -> io::Result<()> {
    persist_dkim_key_on_disk_with_policy(
        base_dir,
        domain,
        selector,
        private_key_pem,
        seal_key,
        false,
    )
}

pub(crate) fn persist_dkim_key_on_disk_with_policy(
    base_dir: &Path,
    domain: &str,
    selector: &str,
    private_key_pem: &str,
    seal_key: Option<&[u8; 32]>,
    allow_plaintext_dev: bool,
) -> io::Result<()> {
    use std::io::Write;

    if seal_key.is_none() && !allow_plaintext_dev {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing plaintext dkim.json write without dkim_seal_key",
        ));
    }

    let domain_dir = base_dir.join(domain);
    fs::create_dir_all(&domain_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&domain_dir, fs::Permissions::from_mode(0o700))?;
    }

    let record = Zeroizing::new(PersistedDkimJson {
        selector: selector.to_string(),
        private_key: private_key_pem.to_string(),
    });
    let payload = Zeroizing::new(serde_json::to_vec(&*record).map_err(io::Error::other)?);
    drop(record);

    let (disk_bytes, tmp_path, final_path, stale_plaintext_path) = if let Some(key) = seal_key {
        let sealed = seal_dkim_record(key, domain, &payload)?;
        (
            Zeroizing::new(sealed),
            domain_dir.join("dkim.enc.tmp"),
            domain_dir.join("dkim.enc"),
            Some(domain_dir.join("dkim.json")),
        )
    } else {
        (
            payload,
            domain_dir.join("dkim.json.tmp"),
            domain_dir.join("dkim.json"),
            None,
        )
    };

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(&disk_bytes)?;
    file.sync_all()?;
    drop(file);
    drop(disk_bytes);
    fs::rename(&tmp_path, &final_path)?;
    if let Some(plain_path) = stale_plaintext_path
        && plain_path.is_file()
    {
        let _ = fs::remove_file(&plain_path);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn load_dkim_directory(
    dir: &Path,
    primary_domain: &str,
    default_selector: &str,
    seal_key: Option<&[u8; 32]>,
    out: &mut HashMap<String, Arc<LoadedDomainDkim>>,
) {
    load_dkim_directory_with_policy(dir, primary_domain, default_selector, seal_key, false, out)
}

pub(crate) fn load_dkim_directory_with_policy(
    dir: &Path,
    primary_domain: &str,
    default_selector: &str,
    seal_key: Option<&[u8; 32]>,
    allow_plaintext_dev: bool,
    out: &mut HashMap<String, Arc<LoadedDomainDkim>>,
) {
    if !dir.exists() {
        return;
    }

    // Never fall back to plaintext DKIM files when encrypted/enclave sealing is configured
    // or when plaintext dev mode is not explicitly enabled.
    let permit_plaintext = seal_key.is_none() && allow_plaintext_dev;

    let root_priv = dir.join("private");
    if permit_plaintext
        && root_priv.is_file()
        && let Ok(pem) = fs::read(&root_priv).map(Zeroizing::new)
    {
        let sel = fs::read_to_string(dir.join("selector"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_selector.to_string());
        if let Ok(loaded) = parse_loaded_dkim_key(primary_domain, &sel, &pem) {
            out.insert(primary_domain.to_ascii_lowercase(), Arc::new(loaded));
        }
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if path.is_dir() {
            let Ok(domain) = sanitize_domain_name(file_name) else {
                continue;
            };

            let enc_path = path.join("dkim.enc");
            if enc_path.is_file() {
                if let Some(key) = seal_key
                    && let Ok(raw_enc) = fs::read(&enc_path)
                    && let Ok(raw_plain) = unseal_dkim_record(key, &domain, &raw_enc)
                    && let Ok(mut parsed) = serde_json::from_slice::<PersistedDkimJson>(&raw_plain)
                {
                    if let Ok(loaded) = parse_loaded_dkim_key(
                        &domain,
                        &parsed.selector,
                        parsed.private_key.as_bytes(),
                    ) {
                        out.insert(domain.clone(), Arc::new(loaded));
                    }
                    parsed.zeroize();
                }
                continue;
            }

            if !permit_plaintext {
                continue;
            }

            let json_path = path.join("dkim.json");
            if json_path.is_file()
                && let Ok(raw) = fs::read(&json_path).map(Zeroizing::new)
                && let Ok(mut parsed) = serde_json::from_slice::<PersistedDkimJson>(&raw)
            {
                if let Ok(loaded) =
                    parse_loaded_dkim_key(&domain, &parsed.selector, parsed.private_key.as_bytes())
                {
                    out.insert(domain.clone(), Arc::new(loaded));
                }
                parsed.zeroize();
                continue;
            }

            let candidate_priv = [
                path.join("private"),
                path.join("private.pem"),
                path.join("dkim.private"),
            ]
            .into_iter()
            .find(|p| p.is_file());

            if let Some(priv_path) = candidate_priv
                && let Ok(pem) = fs::read(priv_path).map(Zeroizing::new)
            {
                let sel = fs::read_to_string(path.join("selector"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| default_selector.to_string());
                if let Ok(loaded) = parse_loaded_dkim_key(&domain, &sel, &pem) {
                    out.insert(domain, Arc::new(loaded));
                }
            }
        } else if path.is_file() {
            let stem = file_name
                .strip_suffix(".pem")
                .or_else(|| file_name.strip_suffix(".key"));
            if let Some(dom_candidate) = stem
                && let Ok(domain) = sanitize_domain_name(dom_candidate)
                && let Ok(pem) = fs::read(&path).map(Zeroizing::new)
                && let Ok(loaded) = parse_loaded_dkim_key(&domain, default_selector, &pem)
            {
                out.insert(domain, Arc::new(loaded));
            }
        }
    }
}

pub(crate) fn sanitize_domain_name(raw: &str) -> Result<String, String> {
    let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty()
        || d.len() > 253
        || !d.contains('.')
        || d.contains('/')
        || d.contains('\\')
        || d.contains("..")
        || !d
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return Err("invalid domain name".into());
    }
    Ok(d)
}

pub(crate) fn sanitize_selector_name(raw: &str) -> Result<String, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty()
        || s.len() > 63
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid DKIM selector".into());
    }
    Ok(s)
}

pub(crate) fn percent_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
