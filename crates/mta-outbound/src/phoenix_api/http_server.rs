use super::*;
#[cfg(test)]
pub(crate) use monarch::http::write_raw_response_with_timeout;
use monarch::http::{
    HTTP_REQUEST_READ_TIMEOUT, HttpHeadOutcome, MAX_ORACLE_HTTP_BODY_BYTES, read_http_head,
    write_json_response, write_raw_response,
};

pub(crate) async fn handle_http_connection(
    mut stream: TcpStream,
    srv: Arc<PhoenixOutboundServer>,
) -> io::Result<()> {
    let peer_is_loopback = stream
        .peer_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut req_line_bytes = Vec::with_capacity(512);
    let mut line_bytes = Zeroizing::new(Vec::with_capacity(512));
    let mut head_buf = Zeroizing::new(Vec::with_capacity(2048));

    loop {
        let head = match read_http_head(
            &mut reader,
            &mut req_line_bytes,
            &mut line_bytes,
            &mut head_buf,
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
        let method = head.method;
        let path = head.raw_target.split('?').next().unwrap_or("/").to_string();
        let content_length = head.content_length;
        let api_key_hdr = head.api_key_hdr;
        let keep_alive = !head.client_wants_close;

        if method == "GET" && path == "/health" {
            if content_length > 0 {
                write_json_response(&mut write_half, 200, &json!({"ok": true}), false).await?;
                return Ok(());
            }
            write_json_response(&mut write_half, 200, &json!({"ok": true}), keep_alive).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }

        srv.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

        if !srv.verify_api_key(api_key_hdr.as_deref().map(String::as_str)) {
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

        let max_body_bytes = if srv.oracle_only
            || path.starts_with("/api/v1/oracle/")
            || path.starts_with("/api/v1/blind/")
        {
            MAX_ORACLE_HTTP_BODY_BYTES
        } else {
            MAX_HTTP_API_BODY_BYTES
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

        let mut body = Zeroizing::new(vec![0u8; content_length]);
        if content_length > 0 {
            match tokio::time::timeout(HTTP_REQUEST_READ_TIMEOUT, reader.read_exact(&mut body))
                .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            }
        }

        match (method.as_str(), path.as_str()) {
            ("GET", "/status") => {
                let mut status_obj = json!({
                    "ok": true,
                    "role": "elektrine-mta-rust",
                    "started_at": srv.started_at_iso,
                    "seal_key": srv.seal_key_descriptor_json(),
                    "oracle_only": srv.oracle_only,
                });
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
                let (status, resp_json) = srv.monarch.handle_unseal(body, peer_is_loopback);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/retire-previous") => {
                let (status, resp_json) =
                    srv.monarch.handle_retire_previous(body, peer_is_loopback);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/seal") => {
                let (status, resp_json) = srv.monarch.handle_seal(body, peer_is_loopback);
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
                write_json_response(
                    &mut write_half,
                    200,
                    &json!({
                        "ok": true,
                        "key_id": srv.seal_key_id(),
                        "algorithm": "X25519-XChaCha20-Poly1305",
                        "public_key": BASE64.encode(srv.seal_public_key_bytes()),
                        "ed25519_pub": BASE64.encode(srv.seal_key.ed25519_public_key_bytes()),
                        "signature": BASE64.encode(srv.seal_key.signature_bytes()),
                        "xwing_algorithm": OUTBOUND_XWING_SEAL_KEY_ALG,
                        "xwing_public_key": BASE64.encode(srv.seal_key.xwing_public_key_bytes()),
                        "xwing_signature": BASE64.encode(srv.seal_key.xwing_signature_bytes()),
                    }),
                    keep_alive,
                )
                .await?;
            }
            ("GET", "/metrics") => {
                let uptime = srv.started_instant.elapsed().as_secs();
                let ring_depth = srv.deferral_ring.lock().await.items.len();
                let m = &srv.metrics;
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
                     # TYPE elektrine_http_api_uptime_seconds gauge\n\
                     elektrine_http_api_uptime_seconds {}\n",
                    m.requests_total.load(Ordering::Relaxed),
                    m.auth_failures_total.load(Ordering::Relaxed),
                    m.rate_limited_total.load(Ordering::Relaxed),
                    m.sent_ok_total.load(Ordering::Relaxed),
                    m.sent_error_total.load(Ordering::Relaxed),
                    m.deferred_in_ram_total.load(Ordering::Relaxed),
                    ring_depth,
                    m.deferral_dropped_total.load(Ordering::Relaxed),
                    m.dkim_sync_ok_total.load(Ordering::Relaxed),
                    m.dkim_sync_error_total.load(Ordering::Relaxed),
                    m.dkim_delete_ok_total.load(Ordering::Relaxed),
                    m.dkim_delete_error_total.load(Ordering::Relaxed),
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
                    write_json_response(
                        &mut write_half,
                        503,
                        &json!({"success": false, "error": "oracle_only_mode"}),
                        keep_alive,
                    )
                    .await?;
                } else {
                    match srv.handle_send_or_sealed_request(body).await {
                        Ok(SendDispatchOutcome::Delivered { message_id }) => {
                            srv.metrics.sent_ok_total.fetch_add(1, Ordering::Relaxed);
                            write_json_response(
                                &mut write_half,
                                200,
                                &json!({"success": true, "message_id": message_id}),
                                keep_alive,
                            )
                            .await?;
                        }
                        Ok(SendDispatchOutcome::DeferredInRam { message_id }) => {
                            srv.metrics.sent_ok_total.fetch_add(1, Ordering::Relaxed);
                            write_json_response(
                                &mut write_half,
                                202,
                                &json!({
                                    "ok": true,
                                    "queued": true,
                                    "deferred_in_ram": true,
                                    "success": true,
                                    "message_id": message_id,
                                }),
                                keep_alive,
                            )
                            .await?;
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
                let encoded_dom = &p["/api/v1/dkim/domains/".len()..];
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

    Ok(LoadedDomainDkim {
        domain: domain.to_ascii_lowercase(),
        selector: selector.to_string(),
        rsa_key: rsa_signing_key,
        public_key_pem: pub_pem,
        dns_txt_value,
    })
}

pub(crate) fn persist_dkim_key_on_disk(
    base_dir: &Path,
    domain: &str,
    selector: &str,
    private_key_pem: &str,
) -> io::Result<()> {
    use std::io::Write;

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

    let tmp_path = domain_dir.join("dkim.json.tmp");
    let final_path = domain_dir.join("dkim.json");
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
    file.write_all(&payload)?;
    file.sync_all()?;
    drop(file);
    drop(payload);
    fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

pub(crate) fn load_dkim_directory(
    dir: &Path,
    primary_domain: &str,
    default_selector: &str,
    out: &mut HashMap<String, Arc<LoadedDomainDkim>>,
) {
    if !dir.exists() {
        return;
    }

    let root_priv = dir.join("private");
    if root_priv.is_file()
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
