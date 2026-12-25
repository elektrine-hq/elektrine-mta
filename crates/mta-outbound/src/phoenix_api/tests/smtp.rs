use super::*;
use ed25519_dalek::SigningKey as EdSigningKey;

#[tokio::test]
async fn phoenix_api_status_metrics_dkim_and_starttls_send_e2e() {
    let (cert_der, key_der) = generate_self_signed_ed25519_cert();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let tls_acceptor = TlsAcceptor::from(Arc::new(server_tls_cfg));

    let mx_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mx_port = mx_listener.local_addr().unwrap().port();
    let captured_mime = Arc::new(Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured_mime);

    tokio::spawn(async move {
        let (mut tcp, _) = mx_listener.accept().await.unwrap();
        tcp.write_all(b"220 remote.example ESMTP\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        {
            let mut r = BufReader::new(&mut tcp);
            r.read_line(&mut line).await.unwrap();
        }
        tcp.write_all(b"250-remote.example\r\n250 STARTTLS\r\n")
            .await
            .unwrap();
        line.clear();
        {
            let mut r = BufReader::new(&mut tcp);
            r.read_line(&mut line).await.unwrap();
            assert!(line.to_ascii_uppercase().starts_with("STARTTLS"));
        }
        tcp.write_all(b"220 Ready for TLS\r\n").await.unwrap();

        let tls = tls_acceptor.accept(tcp).await.unwrap();
        let (rh, mut wh) = tokio::io::split(tls);
        let mut reader = BufReader::new(rh);

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        wh.write_all(b"250 remote.example\r\n").await.unwrap();

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        wh.write_all(b"250 OK\r\n").await.unwrap();

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        wh.write_all(b"250 OK\r\n").await.unwrap();

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        wh.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            .await
            .unwrap();

        let mut data_buf = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line == ".\r\n" {
                break;
            }
            data_buf.push_str(&line);
        }
        *captured_clone.lock().await = data_buf;
        wh.write_all(b"250 2.0.0 Queued\r\n").await.unwrap();
    });

    let tmp_dkim =
        std::env::temp_dir().join(format!("elektrine-dkim-test-{}", uuid::Uuid::new_v4()));
    let srv = PhoenixOutboundServer::new(PhoenixOutboundConfig {
        mx_hostname: "mx.elektrine.com".into(),
        primary_domain: "elektrine.com".into(),
        api_key: Zeroizing::new("test-secret-api-key".into()),
        dkim_dir: Some(tmp_dkim.clone()),
        legacy_dkim_dirs: Vec::new(),
        default_dkim_selector: "default".into(),
        dns_servers: Vec::new(),
        dnssec_validate: false,
        bind_ipv4: None,
        bind_ipv6: None,
        smtp_port_override: Some(mx_port),
    })
    .unwrap()
    .with_dkim_seal_key([0x3cu8; 32]);

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let srv_clone = Arc::clone(&srv);
    tokio::spawn(async move {
        let _ = srv_clone.serve_http(http_listener).await;
    });

    let (code, _) = raw_http_call(http_addr, "GET", "/health", None, None).await;
    assert_eq!(code, 200);
    let (code, _) = raw_http_call(http_addr, "GET", "/status", Some("wrong"), None).await;
    assert_eq!(code, 401);

    let rsa_pem = generate_test_rsa_pem();
    let put_body = json!({
        "selector": "default",
        "private_key": rsa_pem,
    })
    .to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/elektrine.com",
        Some("test-secret-api-key"),
        Some(&put_body),
    )
    .await;
    assert_eq!(code, 200);

    let (code, get_dkim_body) = raw_http_call(
        http_addr,
        "GET",
        "/api/v1/dkim/domains/elektrine.com",
        Some("test-secret-api-key"),
        None,
    )
    .await;
    assert_eq!(code, 200);
    let dkim_json: JsonValue = serde_json::from_str(&get_dkim_body).unwrap();
    assert_eq!(dkim_json["selector"], "default");
    assert_eq!(dkim_json["host"], "default._domainkey.elektrine.com");
    assert!(
        dkim_json["value"]
            .as_str()
            .unwrap()
            .starts_with("v=DKIM1; k=rsa; p=")
    );
    assert_eq!(dkim_json["private_key"], "[present]");

    let send_body = json!({
        "from": "Alice <alice@elektrine.com>",
        "to": ["bob@remote.example"],
        "subject": "Rust MTA Cutover Test",
        "text_body": "Zero-disk Rust MTA outbound verification.",
        "html_body": "<p>Zero-disk Rust MTA outbound verification.</p>"
    })
    .to_string();

    let (code, send_resp) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/send",
        Some("test-secret-api-key"),
        Some(&send_body),
    )
    .await;
    assert_eq!(code, 200, "send failed: {send_resp}");
    let send_json: JsonValue = serde_json::from_str(&send_resp).unwrap();
    assert_eq!(send_json["success"], true);
    assert!(
        send_json["message_id"]
            .as_str()
            .unwrap()
            .ends_with("@elektrine.com>")
    );

    let delivered = captured_mime.lock().await.clone();
    assert!(delivered.contains("DKIM-Signature: v=1; a=rsa-sha256;"));
    assert!(delivered.contains("d=elektrine.com"));
    assert!(delivered.contains("Subject: Rust MTA Cutover Test"));

    let (code, status_resp) = raw_http_call(
        http_addr,
        "GET",
        "/status",
        Some("test-secret-api-key"),
        None,
    )
    .await;
    assert_eq!(code, 200);
    let st_json: JsonValue = serde_json::from_str(&status_resp).unwrap();
    assert_eq!(st_json["ok"], true);

    let (code, metrics_resp) = raw_http_call(
        http_addr,
        "GET",
        "/metrics",
        Some("test-secret-api-key"),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert!(metrics_resp.contains("elektrine_http_api_sent_ok_total 1"));
    assert!(metrics_resp.contains("elektrine_http_api_dkim_sync_ok_total 1"));
    assert!(metrics_resp.contains("elektrine_http_api_auth_failures_total 1"));

    let _ = fs::remove_dir_all(&tmp_dkim);
}

#[tokio::test]
async fn phoenix_api_http11_keep_alive_reuses_single_tcp_stream() {
    let srv = PhoenixOutboundServer::new(PhoenixOutboundConfig {
        mx_hostname: "mx.elektrine.com".into(),
        primary_domain: "elektrine.com".into(),
        api_key: Zeroizing::new("keepalive-api-key".into()),
        dkim_dir: None,
        legacy_dkim_dirs: Vec::new(),
        default_dkim_selector: "default".into(),
        dns_servers: Vec::new(),
        dnssec_validate: false,
        bind_ipv4: None,
        bind_ipv6: None,
        smtp_port_override: None,
    })
    .unwrap();

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.serve_http(http_listener).await;
    });

    let mut stream = TcpStream::connect(http_addr).await.unwrap();
    let (rh, mut wh) = stream.split();
    let mut reader = BufReader::new(rh);

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    for (idx, path) in ["/status", "/metrics", "/api/v1/dkim/domains/elektrine.com"]
        .into_iter()
        .enumerate()
    {
        let nonce = format!("keepalive-nonce-{idx}");
        let sig = ::monarch::http::compute_http_hmac_sha256_hex(
            b"keepalive-api-key",
            "GET",
            path,
            &ts,
            &nonce,
            b"",
        );
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: keepalive-api-key\r\n\
             X-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
             X-Elektrine-Signature: {sig}\r\nContent-Length: 0\r\n\r\n"
        );
        wh.write_all(req.as_bytes()).await.unwrap();
        wh.flush().await.unwrap();

        let mut status_line = String::new();
        reader.read_line(&mut status_line).await.unwrap();
        assert!(
            status_line.starts_with("HTTP/1.1 "),
            "unexpected status line on reused TCP connection for {path}: {status_line:?}"
        );

        let mut content_len = 0usize;
        let mut saw_keep_alive = false;
        loop {
            let mut hdr = String::new();
            reader.read_line(&mut hdr).await.unwrap();
            if hdr == "\r\n" || hdr.is_empty() {
                break;
            }
            if let Some((k, v)) = hdr.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap();
                } else if k.trim().eq_ignore_ascii_case("connection") {
                    saw_keep_alive = v.to_ascii_lowercase().contains("keep-alive");
                }
            }
        }
        assert!(saw_keep_alive, "expected Connection: keep-alive on {path}");
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).await.unwrap();
    }
}

#[test]
fn dot_stuffing_preserves_crlf_without_extra_blank_line() {
    let mime = b"Subject: Test\r\n\r\n.leading dot\r\nnormal line\r\n";
    let stuffed = build_dot_stuffed_smtp_data(mime);
    assert_eq!(
        &stuffed[..],
        b"Subject: Test\r\n\r\n..leading dot\r\nnormal line\r\n.\r\n"
    );
}

#[tokio::test]
async fn phoenix_api_send_flushes_large_html_over_starttls() {
    let (cert_der, key_der) = generate_self_signed_ed25519_cert();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let tls_acceptor = TlsAcceptor::from(Arc::new(server_tls_cfg));

    let listen_sock = TcpSocket::new_v4().unwrap();
    let _ = listen_sock.set_recv_buffer_size(4096);
    listen_sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mx_listener = listen_sock.listen(16).unwrap();
    let mx_port = mx_listener.local_addr().unwrap().port();
    let captured_bytes = Arc::new(Mutex::new(0usize));
    let captured_clone = Arc::clone(&captured_bytes);

    tokio::spawn(async move {
        let (tcp, _) = mx_listener.accept().await.unwrap();
        let mut tcp_reader = BufReader::new(tcp);
        let mut line = String::new();

        tcp_reader
            .get_mut()
            .write_all(b"220 gmail-smtp-in.l.google.com ESMTP\r\n")
            .await
            .unwrap();
        tcp_reader.read_line(&mut line).await.unwrap();
        tcp_reader
            .get_mut()
            .write_all(b"250-gmail-smtp-in.l.google.com\r\n250 STARTTLS\r\n")
            .await
            .unwrap();

        line.clear();
        tcp_reader.read_line(&mut line).await.unwrap();
        tcp_reader
            .get_mut()
            .write_all(b"220 2.0.0 Ready to start TLS\r\n")
            .await
            .unwrap();

        let tls = tls_acceptor.accept(tcp_reader.into_inner()).await.unwrap();
        let (rh, mut wh) = tokio::io::split(tls);
        let mut reader = BufReader::new(rh);

        for reply in [
            &b"250 gmail-smtp-in.l.google.com\r\n"[..],
            &b"250 2.1.0 OK\r\n"[..],
            &b"250 2.1.5 OK\r\n"[..],
            &b"354 Go ahead\r\n"[..],
        ] {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            wh.write_all(reply).await.unwrap();
            wh.flush().await.unwrap();
        }

        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut total = 0usize;
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "unexpected EOF before <CRLF>.<CRLF>");
            if line == ".\r\n" {
                break;
            }
            total += n;
        }
        *captured_clone.lock().await = total;
        wh.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
        wh.flush().await.unwrap();
    });

    let srv = PhoenixOutboundServer::new(PhoenixOutboundConfig {
        mx_hostname: "mx.elektrine.com".into(),
        primary_domain: "elektrine.com".into(),
        api_key: Zeroizing::new("large-html-key".into()),
        dkim_dir: None,
        legacy_dkim_dirs: Vec::new(),
        default_dkim_selector: "default".into(),
        dns_servers: Vec::new(),
        dnssec_validate: false,
        bind_ipv4: None,
        bind_ipv6: None,
        smtp_port_override: Some(mx_port),
    })
    .unwrap()
    .with_dkim_seal_key([0x3cu8; 32]);

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.serve_http(http_listener).await;
    });

    let large_html = format!(
        "<html><body>{}</body></html>",
        "<p>forwarded ebay block</p>\n".repeat(20_000)
    );
    let send_body = json!({
        "from": "alias@elektrine.com",
        "to": ["recipient@gmail.com"],
        "subject": "Fwd: Large HTML Forward",
        "html_body": large_html,
    })
    .to_string();

    let (code, resp) = tokio::time::timeout(
        Duration::from_secs(10),
        raw_http_call(
            http_addr,
            "POST",
            "/api/v1/send",
            Some("large-html-key"),
            Some(&send_body),
        ),
    )
    .await
    .expect("large HTML STARTTLS send must not deadlock");
    assert_eq!(code, 200, "unexpected response: {resp}");
    assert!(*captured_bytes.lock().await > 500_000);
}

#[tokio::test]
async fn deliver_to_mx_blocks_non_public_ips() {
    let srv = PhoenixOutboundServer::new(PhoenixOutboundConfig {
        mx_hostname: "mx.elektrine.com".into(),
        primary_domain: "elektrine.com".into(),
        api_key: Zeroizing::new("ssrf-test-key".into()),
        dkim_dir: None,
        legacy_dkim_dirs: Vec::new(),
        default_dkim_selector: "default".into(),
        dns_servers: Vec::new(),
        dnssec_validate: false,
        bind_ipv4: None,
        bind_ipv6: None,
        smtp_port_override: None,
    })
    .unwrap();

    let ssrf_targets: Vec<SocketAddr> = [
        "127.0.0.1:25",
        "[::1]:25",
        "[::ffff:127.0.0.1]:25",
        "10.0.0.1:25",
        "169.254.169.254:25",
        "100.64.1.10:25",
        "[fd00::1]:25",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect();

    let rcpts = ["bob@evil.example".to_string()];
    let mut outcomes = vec![None];
    let mut per_idx_err = vec![None];
    let res = srv
        .deliver_to_mx_host_multi(
            "internal.evil.example",
            &ssrf_targets,
            Vec::new(),
            false,
            "alice@elektrine.com",
            &rcpts,
            &[0],
            b"Subject: SSRF\r\n\r\nBlocked\r\n",
            &mut outcomes,
            &mut per_idx_err,
        )
        .await;
    let err = outcomes
        .pop()
        .flatten()
        .unwrap_or_else(|| match per_idx_err.pop().flatten() {
            Some(e) => Err(e),
            None => res,
        })
        .expect_err("non-public MX targets must be hard-rejected");

    assert!(
        matches!(err, DispatcherError::RemoteHardBounce5xx(_)),
        "expected RemoteHardBounce5xx so SSRF is never queued for retry, got: {err:?}"
    );
}

#[test]
fn http_ram_deferral_ring_delay_has_cryptographic_jitter() {
    for (attempt, min_s, max_s) in [(1u8, 60u64, 90u64), (2, 180, 270), (3, 540, 810)] {
        let secs = HttpRamDeferralRing::delay_for_attempt(attempt).as_secs();
        assert!(
            (min_s..=max_s).contains(&secs),
            "attempt {attempt} delay {secs}s outside {min_s}..={max_s}"
        );
    }
    let samples: HashSet<u64> = (0..16)
        .map(|_| HttpRamDeferralRing::delay_for_attempt(3).as_secs())
        .collect();
    assert!(samples.len() > 1, "expected non-deterministic retry jitter");
}

#[test]
fn header_to_cc_preserve_display_without_widening_rcpt() {
    let mut mixed_req: SendApiRequest = serde_json::from_value(json!({
        "from": "alice@elektrine.com",
        "to": "bob@example.net",
        "header_to": "carol@elektrine.com",
        "header_cc": "bob@example.net",
        "subject": "Mixed CC reply-all check",
        "text_body": "Hello both"
    }))
    .unwrap();

    assert_eq!(
        collect_unique_recipients(&mixed_req),
        vec!["bob@example.net".to_string()],
        "SMTP envelope RCPT TO must only include req.to, never header_to"
    );
    let (mime, _) = build_structured_mime(&mut mixed_req, "elektrine.com").unwrap();
    let mime_str = String::from_utf8_lossy(&mime);
    assert!(mime_str.contains("To: carol@elektrine.com\r\n"));
    assert!(mime_str.contains("Cc: bob@example.net\r\n"));
    assert!(!mime_str.contains("Bcc:"));

    let mut bcc_only_req: SendApiRequest = serde_json::from_value(json!({
        "from": "alice@elektrine.com",
        "to": "bcc@example.net",
        "header_to": [],
        "subject": "BCC only",
        "text_body": "Hidden recipient"
    }))
    .unwrap();
    assert_eq!(
        collect_unique_recipients(&bcc_only_req),
        vec!["bcc@example.net".to_string()]
    );
    let (bcc_mime, _) = build_structured_mime(&mut bcc_only_req, "elektrine.com").unwrap();
    let bcc_mime_str = String::from_utf8_lossy(&bcc_mime);
    assert!(
        !bcc_mime_str.contains("bcc@example.net"),
        "BCC-only delivery must not emit To: bcc@example.net in MIME headers"
    );
}

#[tokio::test]
async fn outbound_mx_verifier_dane_ta_and_servfail_fail_closed() {
    use hickory_resolver::proto::op::{Message, ResponseCode};
    use hickory_resolver::proto::rr::rdata::{A, MX, tlsa};
    use hickory_resolver::proto::rr::{Name, Record};
    use tokio::net::UdpSocket;

    let ta_sk = EdSigningKey::from_bytes(&[0x71u8; 32]);
    let ta_cert = build_ca_or_leaf_ed25519_cert(
        b"Outbound Test TA",
        b"Outbound Test TA",
        None,
        true,
        &ta_sk.verifying_key().to_bytes(),
        &ta_sk,
        1,
    );
    let leaf_sk = EdSigningKey::from_bytes(&[0x72u8; 32]);
    let valid_leaf = build_ca_or_leaf_ed25519_cert(
        b"mx.dane-test.example",
        b"Outbound Test TA",
        Some(b"mx.dane-test.example"),
        false,
        &leaf_sk.verifying_key().to_bytes(),
        &ta_sk,
        2,
    );
    let attacker_sk = EdSigningKey::from_bytes(&[0x73u8; 32]);
    let attacker_self_signed_leaf = build_ca_or_leaf_ed25519_cert(
        b"mx.dane-test.example",
        b"mx.dane-test.example",
        Some(b"mx.dane-test.example"),
        false,
        &attacker_sk.verifying_key().to_bytes(),
        &attacker_sk,
        3,
    );

    let ta_spki = crate::tls_dane::extract_der_spki_slice(ta_cert.as_ref()).unwrap();
    let tlsa_rec = TLSA::new(
        tlsa::CertUsage::DaneTa,
        tlsa::Selector::Spki,
        tlsa::Matching::Sha256,
        Sha256::digest(ta_spki).to_vec(),
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let webpki_verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();

    let mx_verifier = OutboundMxCertVerifier {
        tlsa_records: vec![tlsa_rec],
        strict_dane: true,
        strict_webpki: false,
        webpki_verifier,
    };
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_794_960_000));
    let server_name = ServerName::try_from("mx.dane-test.example").unwrap();

    mx_verifier
        .verify_server_cert(
            &valid_leaf,
            std::slice::from_ref(&ta_cert),
            &server_name,
            &[],
            now,
        )
        .expect("genuine TA-signed leaf matching mx_host SAN must pass");

    assert!(
        mx_verifier
            .verify_server_cert(
                &attacker_self_signed_leaf,
                std::slice::from_ref(&ta_cert),
                &server_name,
                &[],
                now,
            )
            .is_err(),
        "self-signed leaf with matched TA intermediate must be rejected"
    );

    let udp_dns = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_addr = udp_dns.local_addr().unwrap();
    let udp_srv = Arc::clone(&udp_dns);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = udp_srv.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            for q in &req.queries {
                resp.add_query(q.clone());
                match q.query_type() {
                    RecordType::MX => {
                        resp.metadata.response_code = ResponseCode::NoError;
                        resp.metadata.authentic_data = true;
                        let mx_name = Name::from_ascii("mx.servfail-dane.example.").unwrap();
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::MX(MX::new(10, mx_name)),
                        ));
                    }
                    RecordType::TLSA => {
                        resp.metadata.response_code = ResponseCode::ServFail;
                    }
                    RecordType::A => {
                        resp.metadata.response_code = ResponseCode::NoError;
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A::new(93, 184, 216, 34)),
                        ));
                    }
                    _ => {
                        resp.metadata.response_code = ResponseCode::NoError;
                    }
                }
            }
            if let Ok(bytes) = resp.to_vec() {
                let _ = udp_srv.send_to(&bytes, peer).await;
            }
        }
    });

    let mut cfg = base_test_outbound_cfg("servfail-key");
    cfg.dns_servers = vec![dns_addr];
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    let err = srv
        .deliver_single_recipient(
            "alice@elektrine.com",
            "bob@servfail-dane.example",
            "servfail-dane.example",
            b"Subject: DANE Fail Closed\r\n\r\nTest\r\n",
        )
        .await
        .expect_err("TLSA SERVFAIL must fail closed");

    match err {
        DispatcherError::RemoteTempDeferral4xx(msg) => {
            assert!(
                msg.contains("TLSA lookup"),
                "expected TLSA fail-closed 4xx deferral, got: {msg}"
            );
        }
        other => panic!("expected RemoteTempDeferral4xx on TLSA SERVFAIL, got: {other:?}"),
    }
}

#[test]
fn outbound_strips_elektrine_headers_and_bare_cr() {
    let mut structured_req: SendApiRequest = serde_json::from_value(json!({
        "from": "alice@elektrine.com",
        "to": "bob@external.org",
        "subject": "Header Strip Test",
        "text_body": "hello\r.\r\nMAIL FROM:<spoof>",
        "headers": {
            "X-Elektrine-Trace-ID": "secret-trace-uuid-1234",
            "x-elektrine-recipient-type": "bcc",
            "X-Elektrine-Forwarded": "1",
            "List-Unsubscribe": "<mailto:unsub@elektrine.com>"
        }
    }))
    .unwrap();

    let (structured_mime, _) = build_structured_mime(&mut structured_req, "elektrine.com").unwrap();
    let structured_str = String::from_utf8_lossy(&structured_mime);
    assert!(
        !structured_str
            .to_ascii_lowercase()
            .contains("x-elektrine-trace-id")
    );
    assert!(!structured_str.contains("secret-trace-uuid-1234"));
    assert!(
        !structured_str
            .to_ascii_lowercase()
            .contains("x-elektrine-recipient-type")
    );
    assert!(structured_str.contains("X-Elektrine-Forwarded: 1\r\n"));
    assert!(structured_str.contains("List-Unsubscribe: <mailto:unsub@elektrine.com>\r\n"));

    let raw_smuggle = b"From: alice@elektrine.com\r\n\
        X-Elektrine-Trace-ID: trace-9999\r\n\
        X-Elektrine-Recipient-Type: forward\r\n\
        Subject: test\r\n\r\nhello\r.\r\nMAIL FROM:<spoof>";
    let normalized = normalize_crlf_in_ram(raw_smuggle);
    let sanitized = strip_privacy_leaking_client_headers_in_ram(&normalized);
    let wire = build_dot_stuffed_smtp_data(&sanitized);
    let wire_str = String::from_utf8_lossy(&wire);

    assert!(
        !wire_str
            .to_ascii_lowercase()
            .contains("x-elektrine-trace-id")
    );
    assert!(
        !wire_str
            .to_ascii_lowercase()
            .contains("x-elektrine-recipient-type")
    );
    assert!(
        wire_str.contains("\r\n\r\nhello\r\n..\r\nMAIL FROM:<spoof>\r\n.\r\n"),
        "bare CR smuggling payload must be CRLF-normalized and dot-stuffed, got:\n{wire_str:?}"
    );
}

#[tokio::test]
async fn http_head_bounds_auth_before_body_and_oracle_64kib_cap() {
    let oracle_monarch = MonarchBlindOracleConfig {
        oracle_only: true,
        ..Default::default()
    };
    let oracle_srv = PhoenixOutboundServer::new_with_monarch(
        base_test_outbound_cfg("mon12-oracle-key"),
        oracle_monarch,
    )
    .unwrap();

    let oracle_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oracle_addr = oracle_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = oracle_srv.serve_http(oracle_listener).await;
    });

    let full_srv = PhoenixOutboundServer::new(base_test_outbound_cfg("mon12-full-key")).unwrap();
    let full_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let full_addr = full_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = full_srv.serve_http(full_listener).await;
    });

    {
        let mut sock = TcpStream::connect(oracle_addr).await.unwrap();
        let huge_hdr = format!(
            "POST /api/v1/blind/eval HTTP/1.1\r\nHost: localhost\r\nX-Junk: {}\r\n\r\n",
            "A".repeat(20_000)
        );
        let _ = sock.write_all(huge_hdr.as_bytes()).await;
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 431 "),
            "expected 431 for >16 KiB headers, got: {resp_str}"
        );
    }

    {
        let mut sock = TcpStream::connect(oracle_addr).await.unwrap();
        let mut req = String::from("GET /status HTTP/1.1\r\nHost: localhost\r\n");
        for i in 0..65 {
            req.push_str(&format!("X-Hdr-{i}: v\r\n"));
        }
        req.push_str("\r\n");
        let _ = sock.write_all(req.as_bytes()).await;
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 431 "),
            "expected 431 for >64 headers, got: {resp_str}"
        );
    }

    {
        let mut sock = TcpStream::connect(full_addr).await.unwrap();
        let unauth_huge_cl = concat!(
            "POST /api/v1/send HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "X-API-Key: wrong-key\r\n",
            "Content-Length: 500000000\r\n\r\n"
        );
        sock.write_all(unauth_huge_cl.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut resp))
            .await
            .expect("401 must return immediately without waiting to read unauthenticated body")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 401 "),
            "expected 401 before body allocation/read, got: {resp_str}"
        );
    }

    let ts_413 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    for (idx, (addr, key, path)) in [
        (oracle_addr, "mon12-oracle-key", "/api/v1/blind/eval"),
        (full_addr, "mon12-full-key", "/api/v1/oracle/eval"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let nonce = format!("cap-64k-nonce-{idx}");
        let sig = "0".repeat(64);
        let over_64k = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {key}\r\n\
             X-Elektrine-Timestamp: {ts_413}\r\nX-Elektrine-Nonce: {nonce}\r\n\
             X-Elektrine-Signature: {sig}\r\nContent-Length: 70000\r\n\r\n"
        );
        sock.write_all(over_64k.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut resp))
            .await
            .expect("413 must return immediately without reading 70 KiB body")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 413 "),
            "expected 413 for >64 KiB body on {path}, got: {resp_str}"
        );
    }
}

#[test]
fn dnssec_default_and_mta_sts_parsing_and_matching() {
    assert!(parse_dnssec_validate_env(None));
    assert!(parse_dnssec_validate_env(Some("")));
    assert!(parse_dnssec_validate_env(Some("   ")));
    assert!(parse_dnssec_validate_env(Some("1")));
    assert!(parse_dnssec_validate_env(Some("true")));
    assert!(parse_dnssec_validate_env(Some("TRUE")));
    assert!(parse_dnssec_validate_env(Some("yes")));
    assert!(parse_dnssec_validate_env(Some("on")));
    assert!(!parse_dnssec_validate_env(Some("0")));
    assert!(!parse_dnssec_validate_env(Some("false")));
    assert!(!parse_dnssec_validate_env(Some("FALSE")));
    assert!(!parse_dnssec_validate_env(Some("no")));
    assert!(!parse_dnssec_validate_env(Some("off")));

    assert_eq!(
        parse_mta_sts_txt_record("v=STSv1; id=20261118T010203Z;"),
        Some("20261118T010203Z".to_string())
    );
    assert!(parse_mta_sts_txt_record("v=STSv2; id=abc123").is_none());
    assert!(parse_mta_sts_txt_record("id=abc123; v=STSv1").is_none());
    assert!(parse_mta_sts_txt_record("v=STSv1; id=bad_underscore").is_none());

    let body = "\
version: STSv1\r\n\
mode: enforce\r\n\
mx: mx1.example.com\r\n\
mx: *.mail.example.com\r\n\
max_age: 604800\r\n";
    let policy = parse_mta_sts_policy_body(body, "20261118T010203Z").unwrap();
    assert_eq!(policy.mode, MtaStsMode::Enforce);
    assert_eq!(policy.max_age, 604_800);
    assert!(policy.matches_mx("mx1.example.com"));
    assert!(policy.matches_mx("MX1.EXAMPLE.COM."));
    assert!(policy.matches_mx("edge.mail.example.com"));
    assert!(!policy.matches_mx("mail.example.com"));
    assert!(!policy.matches_mx("deep.sub.mail.example.com"));
    assert!(!policy.matches_mx("attacker.example.org"));
    assert!(!policy.matches_mx("1.2.3.4"));
}

#[test]
fn strict_webpki_rejects_self_signed_under_mta_sts_enforce() {
    use ed25519_dalek::SigningKey;

    let self_signed_sk = SigningKey::from_bytes(&[0x5Au8; 32]);
    let self_signed_leaf = build_ca_or_leaf_ed25519_cert(
        b"mx.strict-sts.example",
        b"mx.strict-sts.example",
        Some(b"mx.strict-sts.example"),
        false,
        &self_signed_sk.verifying_key().to_bytes(),
        &self_signed_sk,
        7,
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let webpki_verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();

    let strict_verifier = OutboundMxCertVerifier {
        tlsa_records: Vec::new(),
        strict_dane: false,
        strict_webpki: true,
        webpki_verifier: Arc::clone(&webpki_verifier),
    };
    let opportunistic_verifier = OutboundMxCertVerifier {
        tlsa_records: Vec::new(),
        strict_dane: false,
        strict_webpki: false,
        webpki_verifier,
    };

    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_794_960_000));
    let server_name = ServerName::try_from("mx.strict-sts.example").unwrap();

    assert!(
        strict_verifier
            .verify_server_cert(&self_signed_leaf, &[], &server_name, &[], now)
            .is_err(),
        "strict_webpki (MTA-STS enforce) must reject self-signed MX certificate"
    );
    assert!(
        opportunistic_verifier
            .verify_server_cert(&self_signed_leaf, &[], &server_name, &[], now)
            .is_ok(),
        "opportunistic TLS without DANE/MTA-STS must still allow self-signed MX certificate"
    );
}

#[tokio::test]
async fn read_smtp_reply_bounds_line_continuation_deadline() {
    let ok_wire = b"250-mx.example\r\n250-STARTTLS\r\n250 SIZE 26214400\r\n";
    let mut r = BufReader::new(&ok_wire[..]);
    let (code, lines) = read_smtp_reply_with_timeout(&mut r, b"250", Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(code, 250);
    assert_eq!(lines.len(), 3);

    let mut huge_line = b"250 ".to_vec();
    huge_line.extend(std::iter::repeat_n(b'X', MAX_SMTP_REPLY_LINE_BYTES + 64));
    huge_line.extend_from_slice(b"\r\n");
    let mut r_huge = BufReader::new(&huge_line[..]);
    let err = read_smtp_reply_with_timeout(&mut r_huge, b"250", Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(
        matches!(err, DispatcherError::RemoteTempDeferral4xx(ref m) if m.contains("maximum length")),
        "expected max length deferral, got: {err:?}"
    );

    let mut many_lines = Vec::new();
    for i in 0..=MAX_SMTP_REPLY_LINES {
        many_lines.extend_from_slice(format!("250-line-{i}\r\n").as_bytes());
    }
    many_lines.extend_from_slice(b"250 OK\r\n");
    let mut r_many = BufReader::new(&many_lines[..]);
    let err = read_smtp_reply_with_timeout(&mut r_many, b"250", Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(
        matches!(err, DispatcherError::RemoteTempDeferral4xx(ref m) if m.contains("continuation lines")),
        "expected continuation cap deferral, got: {err:?}"
    );

    let (client, mut server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        for i in 0..10 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            if server
                .write_all(format!("250-drip-{i}\r\n").as_bytes())
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let mut r_slow = BufReader::new(client);
    let err = read_smtp_reply_with_timeout(&mut r_slow, b"250", Duration::from_millis(100))
        .await
        .unwrap_err();
    assert!(
        matches!(err, DispatcherError::RemoteTempDeferral4xx(ref m) if m.contains("timeout")),
        "expected single-deadline timeout, got: {err:?}"
    );
}

#[tokio::test]
async fn temp_4xx_deferral_returns_202_and_tracks_metrics() {
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_port = smtp_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((sock, _)) = smtp_listener.accept().await {
            let mut reader = BufReader::new(sock);
            let _ = reader
                .get_mut()
                .write_all(b"220 mock-mx.example ESMTP\r\n")
                .await;
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    let _ = reader.get_mut().write_all(b"250 mock-mx.example\r\n").await;
                } else if upper.starts_with("MAIL FROM") {
                    let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
                } else if upper.starts_with("RCPT TO") {
                    let _ = reader
                        .get_mut()
                        .write_all(b"451 4.7.1 Temporary greylist deferral\r\n")
                        .await;
                    break;
                }
            }
        }
    });

    let mut cfg = base_test_outbound_cfg("deferral-metrics-key");
    cfg.smtp_port_override = Some(smtp_port);
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let srv_clone = Arc::clone(&srv);
    tokio::spawn(async move {
        let _ = srv_clone.serve_http(http_listener).await;
    });

    let payload = json!({
        "from": "sender@elektrine.com",
        "to": "dest@example.net",
        "subject": "4xx Deferral Test",
        "text_body": "hello"
    })
    .to_string();

    let (code, body) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/send",
        Some("deferral-metrics-key"),
        Some(&payload),
    )
    .await;
    assert_eq!(code, 202, "expected 202 DeferredInRam, got {code}: {body}");
    assert!(body.contains("\"deferred_in_ram\":true"), "body={body}");

    let (m_code, metrics) = raw_http_call(
        http_addr,
        "GET",
        "/metrics",
        Some("deferral-metrics-key"),
        None,
    )
    .await;
    assert_eq!(m_code, 200);
    assert!(
        metrics.contains("elektrine_http_api_deferred_in_ram_total 1"),
        "metrics={metrics}"
    );
    assert!(
        metrics.contains("elektrine_http_api_deferral_ring_depth 1"),
        "metrics={metrics}"
    );
}

#[test]
fn quoted_printable_preserves_ascii_and_escapes() {
    assert_eq!(encode_quoted_printable(b"Hello world\n"), "Hello world\r\n");
    assert_eq!(
        encode_quoted_printable("Price = 10€ ".as_bytes()),
        "Price =3D 10=E2=82=AC=20\r\n"
    );
    assert_eq!(
        encode_quoted_printable(b"From someone\n.dotline\n"),
        "=46rom someone\r\n=2Edotline\r\n"
    );

    let long_line = "a".repeat(120);
    let encoded = encode_quoted_printable(long_line.as_bytes());
    assert!(encoded.contains("=\r\n"));
    for line in encoded.split("\r\n") {
        assert!(
            line.len() <= 76,
            "QP line exceeded 76 chars: {}",
            line.len()
        );
    }

    let mut hdrs = String::new();
    let mut out = Vec::new();
    write_body_entity(&mut hdrs, &mut out, Some("Plain body"), None).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("Content-Transfer-Encoding: quoted-printable\r\n\r\nPlain body\r\n"));
    assert!(!rendered.contains("Content-Transfer-Encoding: base64"));
}

#[test]
fn delivery_warning_redacts_domain_and_smtp_reply() {
    let err = DispatcherError::RemoteHardBounce5xx(
        "550 5.1.1 <victim@secret-recipient.example>: Recipient address rejected".into(),
    );
    let msg = format_sanitized_delivery_warning("hard bounce", &err);
    assert!(
        !msg.contains("secret-recipient.example"),
        "leaked domain: {msg}"
    );
    assert!(!msg.contains("victim@"), "leaked email: {msg}");
    assert!(
        msg.contains("remote_5xx_hard_bounce"),
        "missing code: {msg}"
    );

    let temp_err = DispatcherError::RemoteTempDeferral4xx(
        "451 4.7.1 <alice@other-domain.example>: Greylisted".into(),
    );
    let temp_msg = format_sanitized_delivery_warning("deferred delivery", &temp_err);
    assert!(
        !temp_msg.contains("other-domain.example"),
        "leaked domain: {temp_msg}"
    );
    assert!(!temp_msg.contains("alice@"), "leaked email: {temp_msg}");
    assert!(
        temp_msg.contains("remote_4xx_deferral"),
        "missing code: {temp_msg}"
    );
}

#[tokio::test]
async fn outbound_smtp_write_times_out_on_stalled_peer() {
    let (client, _stalled_server) = tokio::io::duplex(64);
    let mut reader = BufReader::new(client);
    let res = tokio::time::timeout(
        Duration::from_millis(250),
        smtp_write_and_flush_with_timeout(
            reader.get_mut(),
            &[b'X'; 4096],
            Duration::from_millis(40),
        ),
    )
    .await;
    assert!(res.is_ok(), "write helper hung past outer timeout");
    let err = res.unwrap().unwrap_err();
    assert!(
        matches!(err, DispatcherError::RemoteTempDeferral4xx(ref m) if m.contains("timeout")),
        "expected timeout 4xx error, got: {err:?}"
    );
}

#[tokio::test]
async fn http_response_write_times_out_on_stalled_client() {
    let (mut server_writer, _stalled_client) = tokio::io::duplex(64);
    let body = vec![b'Z'; 8192];
    let res = tokio::time::timeout(
        Duration::from_millis(250),
        write_raw_response_with_timeout(
            &mut server_writer,
            200,
            "application/json",
            &body,
            false,
            Duration::from_millis(40),
        ),
    )
    .await;
    assert!(res.is_ok(), "write_raw_response hung past outer timeout");
    let err = res.unwrap().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn dane_dnssec_proof_secure_and_ehlo_starttls() {
    use hickory_resolver::proto::rr::Name;
    use hickory_resolver::proto::rr::rdata::MX;
    use hickory_resolver::proto::rr::rdata::tlsa::{CertUsage, Matching, Selector};

    let mut prod_cfg = base_test_outbound_cfg("h02-prod-dnssec");
    prod_cfg.dns_servers = vec![
        SocketAddr::from(([1, 1, 1, 1], 53)),
        SocketAddr::from(([9, 9, 9, 9], 53)),
    ];
    prod_cfg.dnssec_validate = parse_dnssec_validate_env(None);
    let srv = PhoenixOutboundServer::new(prod_cfg).unwrap();
    assert!(srv.trust_dnssec_ad);
    assert!(srv.dane_resolver.is_some());

    let domain = Name::from_ascii("elektrine.com.").unwrap();
    let mx_name = Name::from_ascii("mx.elektrine.com.").unwrap();
    let mut mx_secure =
        Record::from_rdata(domain.clone(), 300, RData::MX(MX::new(10, mx_name.clone())));
    mx_secure.proof = Proof::Secure;
    let (hosts, auth) = extract_mx_hosts_and_dnssec_auth(&[mx_secure], false, true, true);
    assert_eq!(hosts, vec![(10, "mx.elektrine.com".to_string())]);
    assert!(
        auth,
        "Proof::Secure MX must authenticate DANE even when AD bit is false"
    );

    let mut mx_insecure = Record::from_rdata(domain, 300, RData::MX(MX::new(10, mx_name)));
    mx_insecure.proof = Proof::Insecure;
    let (_, auth_insecure) = extract_mx_hosts_and_dnssec_auth(&[mx_insecure], true, true, true);
    assert!(
        !auth_insecure,
        "Proof::Insecure MX must never authenticate DANE even if AD bit is spoofed"
    );

    let tlsa_owner = Name::from_ascii("_25._tcp.mx.elektrine.com.").unwrap();
    let tlsa_data = TLSA::new(
        CertUsage::DaneEe,
        Selector::Spki,
        Matching::Sha256,
        vec![0xAA; 32],
    );
    let mut tlsa_secure =
        Record::from_rdata(tlsa_owner.clone(), 300, RData::TLSA(tlsa_data.clone()));
    tlsa_secure.proof = Proof::Secure;
    let mut tlsa_unverified = Record::from_rdata(tlsa_owner, 300, RData::TLSA(tlsa_data));
    tlsa_unverified.proof = Proof::Indeterminate;

    let extracted =
        extract_authenticated_tlsa_records(&[tlsa_secure, tlsa_unverified], false, true, true);
    assert_eq!(
        extracted.len(),
        1,
        "only Proof::Secure TLSA records must be accepted"
    );

    let greeting_spoof = vec![
        "250-starttls.evil.example Hello".to_string(),
        "250 SIZE 10485760".to_string(),
    ];
    assert!(!ehlo_advertises_starttls(&greeting_spoof));

    let substring_spoof = vec![
        "250-mx.example.com".to_string(),
        "250-NOSTARTTLS".to_string(),
        "250-STARTTLS EXTRA".to_string(),
        "250 8BITMIME".to_string(),
    ];
    assert!(!ehlo_advertises_starttls(&substring_spoof));

    let valid_mid = vec![
        "250-mx.example.com".to_string(),
        "250-STARTTLS".to_string(),
        "250 SIZE 26214400".to_string(),
    ];
    assert!(ehlo_advertises_starttls(&valid_mid));

    let valid_last = vec!["250-mx.example.com".to_string(), "250 starttls".to_string()];
    assert!(ehlo_advertises_starttls(&valid_last));

    // Implicit MX absence MUST NOT blindly set AD=true without local DNSSEC proof.
    use hickory_resolver::net::{DnsError, NetError, NoRecords};
    use hickory_resolver::proto::op::{Query, ResponseCode};
    use hickory_resolver::proto::rr::rdata::SOA;
    let query = Query::query(
        Name::from_ascii("implicit.example.").unwrap(),
        RecordType::MX,
    );
    let mut nr = NoRecords::new(query.clone(), ResponseCode::NoError);
    let unsigned_err = NetError::from(DnsError::NoRecordsFound(nr.clone()));
    assert!(!implicit_mx_absence_dnssec_authenticated(
        &unsigned_err,
        false
    ));
    assert!(!implicit_mx_absence_dnssec_authenticated(
        &unsigned_err,
        true
    ));

    let mut secure_soa = Record::from_rdata(
        Name::from_ascii("implicit.example.").unwrap(),
        300,
        SOA::new(
            Name::from_ascii("ns1.implicit.example.").unwrap(),
            Name::from_ascii("hostmaster.implicit.example.").unwrap(),
            1,
            3600,
            600,
            86400,
            300,
        ),
    );
    secure_soa.proof = Proof::Secure;
    nr.soa = Some(Box::new(secure_soa));
    let proven_err = NetError::from(DnsError::NoRecordsFound(nr));
    assert!(implicit_mx_absence_dnssec_authenticated(&proven_err, true));
    assert!(!implicit_mx_absence_dnssec_authenticated(
        &proven_err,
        false
    ));
}

#[tokio::test]
async fn tls_connector_cache_and_same_domain_multi_rcpt_batching() {
    use std::sync::atomic::AtomicUsize;

    assert!(build_outbound_smtp_tls_connector(Vec::new(), false, false).is_ok());
    assert!(build_outbound_smtp_tls_connector(Vec::new(), false, true).is_ok());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let accepts = Arc::new(AtomicUsize::new(0));
    let rcpts_seen = Arc::new(AtomicUsize::new(0));
    let data_count = Arc::new(AtomicUsize::new(0));

    let a_srv = Arc::clone(&accepts);
    let r_srv = Arc::clone(&rcpts_seen);
    let d_srv = Arc::clone(&data_count);

    let smtp_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        a_srv.fetch_add(1, Ordering::SeqCst);
        let (rh, mut wh) = sock.into_split();
        let mut reader = BufReader::new(rh);
        wh.write_all(b"220 mock-mx.batch.example ESMTP\r\n")
            .await
            .unwrap();
        wh.flush().await.unwrap();

        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            let upper = line.trim().to_ascii_uppercase();
            if upper.starts_with("EHLO") {
                wh.write_all(b"250 mock-mx.batch.example\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("MAIL FROM") {
                wh.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
            } else if upper.starts_with("RCPT TO:") {
                r_srv.fetch_add(1, Ordering::SeqCst);
                if upper.contains("TEMP@BATCH.EXAMPLE") {
                    wh.write_all(b"450 4.2.0 greylisted\r\n").await.unwrap();
                } else {
                    wh.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
                }
            } else if upper == "DATA" {
                d_srv.fetch_add(1, Ordering::SeqCst);
                wh.write_all(b"354 End data with <CRLF>.<CRLF>\r\n")
                    .await
                    .unwrap();
                wh.flush().await.unwrap();
                loop {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if line == ".\r\n" {
                        break;
                    }
                }
                wh.write_all(b"250 2.0.0 Queued\r\n").await.unwrap();
            } else if upper == "QUIT" {
                wh.write_all(b"221 Bye\r\n").await.unwrap();
                wh.flush().await.unwrap();
                break;
            }
            wh.flush().await.unwrap();
        }
    });

    let mut cfg = base_test_outbound_cfg("p12-batch-test");
    cfg.smtp_port_override = Some(addr.port());
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    let payload = serde_json::to_vec(&json!({
        "sender": "sender@elektrine.com",
        "from": "sender@elektrine.com",
        "to": ["alice@batch.example", "bob@batch.example"],
        "cc": ["temp@batch.example"],
        "subject": "Batch domain test",
        "text_body": "Single DATA payload"
    }))
    .unwrap();

    let outcome = srv
        .handle_send_payload_outcome(Zeroizing::new(payload))
        .await
        .unwrap();
    assert!(matches!(outcome, SendDispatchOutcome::Delivered { .. }));

    smtp_task.await.unwrap();
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(rcpts_seen.load(Ordering::SeqCst), 3);
    assert_eq!(data_count.load(Ordering::SeqCst), 1);

    let mut ring = srv.deferral_ring.lock().await;
    assert_eq!(ring.items.len(), 1);
    while let Some(mut popped) = ring.pop_due() {
        zeroize_with_fence(&mut *popped.mime_bytes);
    }
}

#[tokio::test]
async fn high4_deferral_drainer_is_concurrent_respects_per_domain_cap_and_deadline() {
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_port = smtp_listener.local_addr().unwrap().port();
    let fast_delivered = Arc::new(tokio::sync::Notify::new());
    let fast_delivered_srv = Arc::clone(&fast_delivered);
    let slow_started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let slow_started_srv = Arc::clone(&slow_started);

    let smtp_handle = tokio::spawn(async move {
        while let Ok((sock, _)) = smtp_listener.accept().await {
            let fast_notify = Arc::clone(&fast_delivered_srv);
            let slow_cnt = Arc::clone(&slow_started_srv);
            tokio::spawn(async move {
                let (rh, mut wh) = sock.into_split();
                let mut reader = BufReader::new(rh);
                let _ = wh.write_all(b"220 mock-mx.example ESMTP\r\n").await;
                let _ = wh.flush().await;
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let upper = line.trim().to_ascii_uppercase();
                    if upper.starts_with("EHLO") || upper.starts_with("MAIL FROM") {
                        let _ = wh.write_all(b"250 OK\r\n").await;
                    } else if upper.starts_with("RCPT TO:") {
                        if upper.contains("SLOW.TARPIT") {
                            slow_cnt.fetch_add(1, Ordering::SeqCst);
                            // Tarpit: hold connection open without replying.
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            break;
                        } else {
                            let _ = wh.write_all(b"250 OK\r\n").await;
                        }
                    } else if upper == "DATA" {
                        let _ = wh.write_all(b"354 Go\r\n").await;
                        let _ = wh.flush().await;
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0
                                || line == ".\r\n"
                            {
                                break;
                            }
                        }
                        let _ = wh.write_all(b"250 OK\r\n").await;
                        fast_notify.notify_one();
                    } else if upper == "QUIT" {
                        let _ = wh.write_all(b"221 Bye\r\n").await;
                        let _ = wh.flush().await;
                        break;
                    }
                    let _ = wh.flush().await;
                }
            });
        }
    });

    let mut cfg = base_test_outbound_cfg("high4-concurrent-key");
    cfg.smtp_port_override = Some(smtp_port);
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    // Enqueue 3 due items to slow.tarpit (exceeding per-domain cap of 2) followed
    // by 1 due item to fast.example.
    {
        let mut ring = srv.deferral_ring.lock().await;
        let shared = ring
            .encrypt_shared_mime(b"From: a@elektrine.com\r\nSubject: Hi\r\n\r\nBody\r\n")
            .unwrap();
        for i in 0..3 {
            ring.push_with_shared_mime(
                "a@elektrine.com".into(),
                format!("u{i}@slow.tarpit"),
                "elektrine.com".into(),
                Arc::clone(&shared),
                0,
                Duration::ZERO,
                false,
            )
            .unwrap();
        }
        ring.push_with_shared_mime(
            "a@elektrine.com".into(),
            "ok@fast.example".into(),
            "elektrine.com".into(),
            shared,
            0,
            Duration::ZERO,
            false,
        )
        .unwrap();
    }

    srv.drain_due_deferrals().await;

    // Fast domain MUST complete promptly even though slow.tarpit is stalled!
    tokio::time::timeout(Duration::from_secs(2), fast_delivered.notified())
        .await
        .expect("healthy domain must not be blocked by slow.tarpit in deferral drainer");

    tokio::time::sleep(Duration::from_millis(100)).await;
    // At most MAX_DEFERRAL_PER_DOMAIN_CONCURRENCY (2) slow.tarpit tasks may run concurrently;
    // the 3rd slow.tarpit item must still be waiting in the ring.
    assert_eq!(
        slow_started.load(Ordering::SeqCst),
        MAX_DEFERRAL_PER_DOMAIN_CONCURRENCY
    );
    assert_eq!(srv.deferral_ring.lock().await.items.len(), 1);

    // Overall wall-clock deadline on deliver_domain_recipients_with_deadline cancels stalled peer.
    let res = srv
        .deliver_domain_recipients_with_deadline(
            "a@elektrine.com",
            &["stall@slow.tarpit".to_string()],
            "slow.tarpit",
            b"Subject: Deadline\r\n\r\nBody\r\n",
            Duration::from_millis(150),
        )
        .await;
    assert_eq!(res.len(), 1);
    assert!(
        matches!(res[0].1, Err(DispatcherError::RemoteTempDeferral4xx(ref m)) if m.contains("deadline")),
        "expected deadline deferral, got: {:?}",
        res[0].1
    );

    smtp_handle.abort();
}

#[test]
fn high5_and_med12_ram_ring_deduplicates_bytes_enforces_budget_and_encrypts_envelope() {
    let mut ring = HttpRamDeferralRing::with_max_bytes(8_192).unwrap();
    let payload_bytes = vec![b'X'; 4_096];
    let shared = ring.encrypt_shared_mime(&payload_bytes).unwrap();

    // Pushing 5 recipients sharing one Arc<EncryptedDeferredMime> counts the 4 KiB
    // payload ONCE, fitting easily under the 8 KiB budget!
    for i in 0..5 {
        ring.push_with_shared_mime(
            "secret-sender@elektrine.com".into(),
            format!("secret-rcpt-{i}@external.org"),
            "elektrine.com".into(),
            Arc::clone(&shared),
            0,
            Duration::ZERO,
            false,
        )
        .expect("shared MIME across 5 recipients must stay within 8 KiB budget");
    }
    assert_eq!(ring.items.len(), 5);
    assert_eq!(ring.total_blob_bytes, 4_096 + 16);
    assert!(ring.total_bytes() < 8_192);

    // MED-12: Verify neither mail_from nor rcpt_to appears in plaintext inside RAM ring.
    for item in &ring.items {
        assert!(
            !item
                .envelope_ciphertext
                .windows(b"secret-sender".len())
                .any(|w| w == b"secret-sender"),
            "mail_from must be AEAD-encrypted inside RAM ring"
        );
        assert!(
            !item
                .envelope_ciphertext
                .windows(b"secret-rcpt".len())
                .any(|w| w == b"secret-rcpt"),
            "rcpt_to must be AEAD-encrypted inside RAM ring"
        );
    }

    // Pushing a second distinct 5 KiB payload exceeds the 8 KiB byte budget and rejects cleanly.
    let too_big = vec![b'Y'; 5_000];
    assert!(
        ring.encrypt_shared_mime(&too_big).is_err(),
        "ring must reject when MAX_RAM_RING_BYTES budget would be exceeded"
    );

    // Popping all 5 recipients releases both envelope and shared blob accounting back to 0.
    for _ in 0..5 {
        let popped = ring.pop_due().expect("pop due item");
        assert_eq!(popped.mail_from, "secret-sender@elektrine.com");
        assert!(popped.rcpt_to.starts_with("secret-rcpt-"));
    }
    assert_eq!(ring.total_bytes(), 0);
    assert!(ring.blob_refs.is_empty());
}

#[tokio::test]
async fn high5_high6_and_med12_http_route_caps_health_close_newlines_and_hmac() {
    use ::monarch::http::{HmacReplayVerifier, compute_http_hmac_sha256_hex};

    let secret = "outbound-sec-test-key";
    let srv = PhoenixOutboundServer::new_with_monarch_and_hmac(
        base_test_outbound_cfg(secret),
        MonarchBlindOracleConfig::default(),
        HmacReplayVerifier::new(Zeroizing::new(secret.as_bytes().to_vec()), true),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn({
        let srv = Arc::clone(&srv);
        async move {
            let _ = srv.serve_http(listener).await;
        }
    });

    // HIGH-6: GET /health forces Connection: close even if client asks for keep-alive.
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .expect("GET /health must close connection immediately")
            .unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.to_ascii_lowercase().contains("connection: close"));
    }

    // HIGH-6: Multiple leading blank lines rejected with 400.
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"\r\n\r\nGET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 400 "), "got: {text}");
    }

    // MED-12: Unsigned authenticated request rejected when require_hmac = true.
    let (st, _) = raw_http_call_unsigned(addr, "GET", "/status", Some(secret), None).await;
    assert_eq!(st, 401);

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();

    let signed_request = |method: &str, path: &str, nonce: &str, body: &[u8]| {
        let sig =
            compute_http_hmac_sha256_hex(secret.as_bytes(), method, path, &now_ts, nonce, body);
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {secret}\r\n\
             X-Elektrine-Timestamp: {now_ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
             X-Elektrine-Signature: {sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let body_owned = body.to_vec();
        async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(head.as_bytes()).await.unwrap();
            if !body_owned.is_empty() {
                // Server may reject early (e.g. 413) and close before reading the body.
                let _ = s.write_all(&body_owned).await;
            }
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp).await;
            let text = String::from_utf8_lossy(&resp);
            text.lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        }
    };

    // Valid signed GET /status succeeds, replayed nonce fails 401.
    assert_eq!(
        signed_request("GET", "/status", "out-nonce-0001", b"").await,
        200
    );
    assert_eq!(
        signed_request("GET", "/status", "out-nonce-0001", b"").await,
        401
    );

    // HIGH-5: Route-specific body caps: GET with Content-Length > 0 -> 413; DKIM PUT > 64 KiB -> 413.
    assert_eq!(
        signed_request("GET", "/status", "out-nonce-0002", b"hello").await,
        413
    );
    assert_eq!(
        signed_request(
            "DELETE",
            "/api/v1/dkim/domains/custom.example",
            "out-nonce-0003",
            b"x"
        )
        .await,
        413
    );
    let oversized_dkim = vec![b'A'; 70_000];
    assert_eq!(
        signed_request(
            "PUT",
            "/api/v1/dkim/domains/custom.example",
            "out-nonce-0004",
            &oversized_dkim
        )
        .await,
        413
    );

    // HIGH-5: Recipient cap > MAX_RECIPIENTS_PER_REQUEST (100) rejected with 400.
    let too_many_rcpts: Vec<String> = (0..=MAX_RECIPIENTS_PER_REQUEST)
        .map(|i| format!("user{i}@example.net"))
        .collect();
    let payload = Zeroizing::new(
        json!({
            "from": "sender@elektrine.com",
            "to": too_many_rcpts,
            "subject": "Cap test",
            "text_body": "hi"
        })
        .to_string()
        .into_bytes(),
    );
    let err = srv.handle_send_payload_outcome(payload).await.unwrap_err();
    assert_eq!(err.0, 400);
    assert!(err.1.contains("too many recipients"), "got: {}", err.1);

    handle.abort();
}

#[tokio::test]
async fn med2_null_mx_returns_5xx_and_implicit_mx_enforces_dane_tlsa() {
    use hickory_resolver::proto::op::{Message, ResponseCode};
    use hickory_resolver::proto::rr::rdata::{A, MX};
    use hickory_resolver::proto::rr::{Name, Record};
    use tokio::net::UdpSocket;

    // Unit check: RFC 7505 Null MX (`0 .`) returns MxLookupOutcome::NullMx.
    let null_rec = Record::from_rdata(
        Name::from_ascii("nullmx.example.").unwrap(),
        300,
        RData::MX(MX::new(0, Name::root())),
    );
    assert_eq!(
        extract_mx_lookup_outcome(&[null_rec], true, false, true),
        MxLookupOutcome::NullMx
    );

    let udp_dns = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_addr = udp_dns.local_addr().unwrap();
    let udp_srv = Arc::clone(&udp_dns);
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = udp_srv.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            for q in &req.queries {
                resp.add_query(q.clone());
                let qname = q.name().to_utf8().to_ascii_lowercase();
                if qname == "nullmx.example." && q.query_type() == RecordType::MX {
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.metadata.authentic_data = true;
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::MX(MX::new(0, Name::root())),
                    ));
                } else if qname == "implicit-dane.example." && q.query_type() == RecordType::MX {
                    // Empty MX (implicit-MX) with AD=1.
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.metadata.authentic_data = true;
                } else if qname == "implicit-unsigned.example." && q.query_type() == RecordType::MX
                {
                    // Empty MX (implicit-MX) with AD=0 MUST NOT be treated as DNSSEC-authenticated.
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.metadata.authentic_data = false;
                } else if qname == "_25._tcp.implicit-dane.example."
                    && q.query_type() == RecordType::TLSA
                {
                    // SERVFAIL on implicit-MX TLSA must fail closed if mx_dnssec_ad is set!
                    resp.metadata.response_code = ResponseCode::ServFail;
                } else if q.query_type() == RecordType::A {
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(A::new(93, 184, 216, 34)),
                    ));
                } else {
                    resp.metadata.response_code = ResponseCode::NoError;
                }
            }
            if let Ok(wire) = resp.to_vec() {
                let _ = udp_srv.send_to(&wire, peer).await;
            }
        }
    });

    let mut cfg = base_test_outbound_cfg("med2-test-key");
    cfg.dns_servers = vec![dns_addr];
    cfg.dnssec_validate = false;
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    // 1. Null MX domain MUST hard-bounce 5xx instead of falling back to A/AAAA.
    let null_res = srv
        .deliver_single_recipient(
            "a@elektrine.com",
            "nobody@nullmx.example",
            "nullmx.example",
            b"Subject: Null MX\r\n\r\nBody\r\n",
        )
        .await;
    assert!(
        matches!(null_res, Err(DispatcherError::RemoteHardBounce5xx(ref m)) if m.contains("Null MX")),
        "expected permanent 5xx Null MX bounce, got: {null_res:?}"
    );

    // 2. Implicit-MX domain MUST query `_25._tcp.<rcpt_domain>` TLSA and fail closed on SERVFAIL.
    let implicit_res = srv
        .deliver_single_recipient(
            "a@elektrine.com",
            "user@implicit-dane.example",
            "implicit-dane.example",
            b"Subject: Implicit MX DANE\r\n\r\nBody\r\n",
        )
        .await;
    assert!(
        matches!(implicit_res, Err(DispatcherError::RemoteTempDeferral4xx(ref m)) if m.contains("TLSA lookup")),
        "expected implicit-MX TLSA SERVFAIL fail-closed deferral, got: {implicit_res:?}"
    );

    // 3. Unsigned empty MX (AD=0) MUST NOT fabricate implicit_ad=true, whereas AD=1 is verified.
    assert!(probe_mx_negative_ad_bit(&[dns_addr], "implicit-dane.example").await);
    assert!(!probe_mx_negative_ad_bit(&[dns_addr], "implicit-unsigned.example").await);

    dns_task.abort();
}

#[test]
fn low6_and_low7_jpeg_mime_variants_raw_base64_and_mta_sts_cache_gen() {
    let jpeg_with_exif = vec![
        0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0x00, 0x00, 0xFF, 0xDB, 0x00,
        0x04, 0x00, 0x10, 0xFF, 0xD9,
    ];
    let b64_jpeg = BASE64.encode(&jpeg_with_exif);

    // Structured MIME: image/jpeg; name=..., image/jpg, and magic-byte sniff on octet-stream.
    for ct in [
        "image/jpeg; name=\"holiday.jpg\"",
        "image/jpg",
        "application/octet-stream",
    ] {
        let mut req: SendApiRequest = serde_json::from_value(json!({
            "from": "alice@elektrine.com",
            "to": ["bob@example.net"],
            "subject": "Photo",
            "text_body": "See attached",
            "attachments": [{
                "filename": "photo.bin",
                "content_type": ct,
                "encoding": "base64",
                "data": b64_jpeg,
            }]
        }))
        .unwrap();
        let (mime, _) = build_structured_mime(&mut req, "elektrine.com").unwrap();
        let mime_str = String::from_utf8_lossy(&mime);
        assert!(
            !mime_str.contains(&b64_jpeg),
            "EXIF must be stripped for content_type={ct}"
        );
        // Extract base64 block of the attachment and decode to verify EXIF is gone.
        let att_pos = mime_str
            .find("Content-Transfer-Encoding: base64\r\n\r\n")
            .unwrap();
        let after = &mime_str[att_pos + "Content-Transfer-Encoding: base64\r\n\r\n".len()..];
        let end = after.find("\r\n--").unwrap();
        let clean_b64: String = after[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let decoded = BASE64.decode(clean_b64.as_bytes()).unwrap();
        assert!(!decoded.windows(4).any(|w| w == b"Exif"));
    }

    // Raw MIME multipart/mixed strips EXIF; multipart/signed is left untouched.
    let raw_mixed = format!(
        "From: alice@elektrine.com\r\n\
         Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
         --b1\r\n\
         Content-Type: image/jpeg; name=\"pic.jpg\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n\
         {b64_jpeg}\r\n\
         --b1--\r\n"
    );
    let scrubbed_mixed = strip_jpeg_exif_in_raw_mime_parts(raw_mixed.as_bytes());
    let scrubbed_mixed_str = String::from_utf8_lossy(&scrubbed_mixed);
    assert!(!scrubbed_mixed_str.contains(&b64_jpeg));

    let raw_signed = format!(
        "From: alice@elektrine.com\r\n\
         Content-Type: multipart/signed; boundary=\"s1\"\r\n\r\n\
         --s1\r\n\
         Content-Type: image/jpeg\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n\
         {b64_jpeg}\r\n\
         --s1--\r\n"
    );
    let untouched_signed = strip_jpeg_exif_in_raw_mime_parts(raw_signed.as_bytes());
    assert_eq!(untouched_signed.as_slice(), raw_signed.as_bytes());

    // LOW-7: MTA-STS cache generation counter prevents stale queue entry from evicting updated policy.
    let mut cache = MtaStsPolicyCache::with_capacity(2);
    let mk_policy = |id: &str| MtaStsPolicy {
        id: id.into(),
        mode: MtaStsMode::Enforce,
        max_age: 86_400,
        mx_patterns: vec!["mx.example.com".into()],
    };
    cache.put("a.example".into(), mk_policy("a1"));
    cache.put("b.example".into(), mk_policy("b1"));
    // Refresh a.example (now newer than b.example).
    cache.put("a.example".into(), mk_policy("a2"));
    // Insert c.example -> must evict b.example (oldest active), NOT a.example!
    cache.put("c.example".into(), mk_policy("c1"));

    assert_eq!(
        cache.get_unexpired("a.example").map(|p| p.id),
        Some("a2".to_string()),
        "stale order queue entry must not evict freshly updated a.example"
    );
    assert!(cache.get_unexpired("b.example").is_none());
    assert_eq!(
        cache.get_unexpired("c.example").map(|p| p.id),
        Some("c1".to_string())
    );
}

#[tokio::test]
async fn http_body_budget_permit_released_during_smtp_and_deadline_defers_remaining() {
    // 1. Slow mock MX that holds open for 220ms after accepting connection.
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_port = smtp_listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
    let accepted_tx = Arc::new(Mutex::new(Some(accepted_tx)));
    let accepted_clone = Arc::clone(&accepted_tx);

    tokio::spawn(async move {
        while let Ok((sock, _)) = smtp_listener.accept().await {
            if let Some(tx) = accepted_clone.lock().await.take() {
                let _ = tx.send(());
            }
            tokio::spawn(async move {
                let mut reader = BufReader::new(sock);
                tokio::time::sleep(Duration::from_millis(220)).await;
                let _ = reader
                    .get_mut()
                    .write_all(b"220 slow-mx.example ESMTP\r\n")
                    .await;
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let upper = line.to_ascii_uppercase();
                    if upper.starts_with("EHLO")
                        || upper.starts_with("MAIL FROM")
                        || upper.starts_with("RCPT TO")
                    {
                        let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
                    } else if upper.starts_with("DATA") {
                        let _ = reader.get_mut().write_all(b"354 Go\r\n").await;
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0
                                || line == ".\r\n"
                            {
                                break;
                            }
                        }
                        let _ = reader.get_mut().write_all(b"250 Queued\r\n").await;
                    } else if upper.starts_with("QUIT") {
                        let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                        break;
                    }
                }
            });
        }
    });

    let mut cfg = base_test_outbound_cfg("budget-deadline-key");
    cfg.smtp_port_override = Some(smtp_port);
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    let big_body = "x".repeat(4096);
    let payload = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["bob@dom-one.example", "carol@dom-two.example"],
            "subject": "Budget & Deadline Test",
            "text_body": big_body,
        })
        .to_string()
        .into_bytes(),
    );
    let permit = srv
        .http_body_budget_semaphore
        .clone()
        .try_acquire_many_owned(payload.len() as u32)
        .expect("acquire permit");
    assert!(srv.http_body_budget_semaphore.available_permits() < MAX_INFLIGHT_HTTP_BODY_BYTES);

    let srv_run = Arc::clone(&srv);
    let send_task = tokio::spawn(async move {
        srv_run
            .handle_send_payload_outcome_inner(
                payload,
                Some(permit),
                Duration::from_millis(120),
                None,
            )
            .await
    });

    // Once the SMTP connection is established, the HTTP body budget permit must already be freed.
    tokio::time::timeout(Duration::from_secs(2), accepted_rx)
        .await
        .expect("SMTP delivery should start")
        .unwrap();
    assert_eq!(
        srv.http_body_budget_semaphore.available_permits(),
        MAX_INFLIGHT_HTTP_BODY_BYTES,
        "http_body_budget_semaphore permits must be released after JSON parse, not held across SMTP"
    );

    // Because overall deadline (120ms) expires before the 220ms mock MX finishes,
    // all remaining unsent domains must be deferred in RAM (DeferredInRam -> 202).
    let outcome = send_task
        .await
        .unwrap()
        .expect("must defer cleanly on deadline");
    assert!(
        matches!(outcome, SendDispatchOutcome::DeferredInRam { .. }),
        "expected DeferredInRam when wall-clock deadline exceeded, got: {outcome:?}"
    );
    let ring = srv.deferral_ring.lock().await;
    assert_eq!(
        ring.items.len(),
        2,
        "both unsent domains must be queued into the RAM deferral ring"
    );
}

#[test]
fn ram_deferral_ring_hkdf_subkey_separation_aad_and_popped_zeroize() {
    use chacha20poly1305::XChaCha20Poly1305;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use zeroize::Zeroize;

    let mut ring = HttpRamDeferralRing::new().expect("create RAM deferral ring");
    assert_ne!(*ring.mime_key, *ring.envelope_key);
    assert_ne!(*ring.mime_key, *ring.tag_key);
    assert_ne!(*ring.envelope_key, *ring.tag_key);

    let mime = Zeroizing::new(b"From: a@elektrine.com\r\nSubject: Secret\r\n\r\nBody\r\n".to_vec());
    let shared_mime = ring
        .encrypt_shared_mime(&mime)
        .expect("encrypt shared mime");
    ring.push_with_shared_mime(
        "a@elektrine.com".to_string(),
        "b@external.org".to_string(),
        "elektrine.com".to_string(),
        shared_mime,
        1,
        Duration::ZERO,
        false,
    )
    .expect("enqueue item");

    // Cross-decrypting envelope with mime_key or wrong AAD must fail.
    let item = &ring.items[0];
    let mime_cipher = XChaCha20Poly1305::new((&*ring.mime_key).into());
    let env_cipher = XChaCha20Poly1305::new((&*ring.envelope_key).into());
    assert!(
        mime_cipher
            .decrypt(
                (&item.envelope_nonce).into(),
                Payload {
                    msg: &item.envelope_ciphertext,
                    aad: RAM_RING_ENVELOPE_AAD,
                }
            )
            .is_err(),
        "mime_key must not decrypt envelope ciphertext"
    );
    assert!(
        env_cipher
            .decrypt(
                (&item.envelope_nonce).into(),
                Payload {
                    msg: &item.envelope_ciphertext,
                    aad: RAM_RING_MIME_AAD,
                }
            )
            .is_err(),
        "wrong AAD must fail envelope decryption"
    );

    let mut popped_item = ring.pop_due().expect("item must be immediately due");
    assert_eq!(popped_item.mail_from, "a@elektrine.com");
    assert_eq!(popped_item.rcpt_to, "b@external.org");
    assert_eq!(popped_item.sign_domain, "elektrine.com");
    assert_eq!(&*popped_item.mime_bytes, &*mime);

    // Zeroize clears all secret fields in-place.
    popped_item.zeroize();
    assert!(popped_item.mail_from.is_empty());
    assert!(popped_item.rcpt_to.is_empty());
    assert!(popped_item.sign_domain.is_empty());
    assert!(popped_item.mime_bytes.is_empty());
}

#[tokio::test]
async fn status_returns_verifiable_outbound_attestation_matching_mx_hostname() {
    use ::monarch::http::compute_http_hmac_sha256_hex;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use std::collections::BTreeMap;

    let secret = "status-attestation-test-key";
    let mut cfg = base_test_outbound_cfg(secret);
    cfg.mx_hostname = "mx.elektrine.com".to_string();
    let srv = PhoenixOutboundServer::new(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = srv.serve_http(listener).await;
    });

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let nonce = "status-attest-nonce-0001";
    let sig =
        compute_http_hmac_sha256_hex(secret.as_bytes(), "GET", "/status", &now_ts, nonce, b"");
    let req = format!(
        "GET /status HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {secret}\r\n\
         X-Elektrine-Timestamp: {now_ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
         X-Elektrine-Signature: {sig}\r\nConnection: close\r\n\r\n"
    );

    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp).await.unwrap();
    handle.abort();

    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 "),
        "expected 200 OK from /status, got: {resp_str}"
    );
    let body_str = resp_str.split("\r\n\r\n").nth(1).unwrap();
    let parsed: JsonValue = serde_json::from_str(body_str).unwrap();
    assert_eq!(parsed["relay_hostname"], "mx.elektrine.com");

    let att = &parsed["outbound_attestation"];
    assert_eq!(
        att["version"],
        crate::attestation::OUTBOUND_ATTESTATION_VERSION
    );
    assert_eq!(att["hostname"], "mx.elektrine.com");
    assert_eq!(att["role"], "primary");

    let pub_raw = BASE64
        .decode(att["public_key"].as_str().unwrap().as_bytes())
        .unwrap();
    let pub_arr: [u8; 32] = pub_raw.try_into().unwrap();
    let vk = VerifyingKey::from_bytes(&pub_arr).unwrap();

    let mut fields = BTreeMap::new();
    fields.insert("boot_id".into(), att["boot_id"].as_str().unwrap().into());
    fields.insert("hostname".into(), att["hostname"].as_str().unwrap().into());
    fields.insert(
        "public_key".into(),
        att["public_key"].as_str().unwrap().into(),
    );
    fields.insert("role".into(), att["role"].as_str().unwrap().into());
    if let Some(inv_digest) = att
        .get("runtime_invariants_digest")
        .and_then(|v| v.as_str())
    {
        assert_eq!(inv_digest.len(), 64);
        let parsed_inv: elektrine_core::runtime_invariants::RuntimeInvariants =
            serde_json::from_value(att["runtime_invariants"].clone())
                .expect("valid runtime_invariants JSON");
        assert!(parsed_inv.verify_digest());
        assert_eq!(parsed_inv.invariants_digest_hex, inv_digest);
        fields.insert("runtime_invariants_digest".into(), inv_digest.into());
    }
    if let Some(seal_key_sha256) = att.get("seal_key_sha256").and_then(|v| v.as_str()) {
        assert_eq!(seal_key_sha256.len(), 64);
        fields.insert("seal_key_sha256".into(), seal_key_sha256.into());
    }
    if let Some(report) = att.get("sev_snp_report").and_then(|v| v.as_str()) {
        fields.insert("sev_snp_report".into(), report.into());
    }
    if let Some(ver) = att
        .get("sev_snp_report_data_version")
        .and_then(|v| v.as_str())
    {
        fields.insert("sev_snp_report_data_version".into(), ver.into());
    }
    let canonical = crate::attestation::build_canonical_payload(
        crate::attestation::OUTBOUND_ATTESTATION_VERSION,
        &fields,
    );
    let sig_raw = BASE64
        .decode(att["signature"].as_str().unwrap().as_bytes())
        .unwrap();
    let sig = Signature::from_slice(&sig_raw).unwrap();
    vk.verify(canonical.as_bytes(), &sig)
        .expect("status outbound attestation signature must verify");
}

#[test]
fn stealth_release_plan_aligns_utc_epochs_and_pop_due_eligible_shuffles_batch() {
    use std::collections::HashSet;

    // Plan respects clamping, UTC epoch alignment, and quantized Date <= release_at_ms
    let now_ms = 1_700_000_123_456u64;
    for requested in [1_000u64, 300_000, 900_000, 5_000_000] {
        let plan = compute_stealth_release_plan(now_ms, requested, Some(120_000)).unwrap();
        assert!((MIN_STEALTH_WINDOW_MS..=MAX_STEALTH_WINDOW_MS).contains(&plan.window_ms));
        assert!(plan.hold_ms >= 120_000);
        assert!(plan.hold_ms <= MAX_STEALTH_HOLD_MS);
        let boundary = ((now_ms / plan.window_ms) + 1) * plan.window_ms;
        assert!(plan.release_at_ms >= boundary);
        let window_secs = (plan.window_ms / 1000) as i64;
        assert_eq!(plan.date_epoch_secs.rem_euclid(window_secs), 0);
        assert!(plan.date_epoch_secs <= (plan.release_at_ms / 1000) as i64);
    }

    // Due-eligible pop chooses randomly among due batch members instead of strict FIFO
    let mut first_popped = HashSet::new();
    for _ in 0..32 {
        let mut ring = HttpRamDeferralRing::new().unwrap();
        let mime = ring
            .encrypt_shared_mime(b"Subject: Batch\r\n\r\nhi\r\n")
            .unwrap();
        for i in 0..8 {
            ring.push_with_shared_mime(
                "a@elektrine.com".to_string(),
                format!("user{i}@external-{i}.org"),
                "elektrine.com".to_string(),
                Arc::clone(&mime),
                0,
                Duration::ZERO,
                true,
            )
            .unwrap();
        }
        let popped = ring.pop_due().expect("must pop a due batch item");
        first_popped.insert(popped.rcpt_to.clone());
    }
    assert!(
        first_popped.len() > 1,
        "pop_due_eligible must shuffle across due items instead of strict FIFO"
    );
}

#[tokio::test]
async fn http_send_stealth_returns_202_stealth_metadata_and_metrics() {
    use ::monarch::http::compute_http_hmac_sha256_hex;

    let secret = "http-stealth-test-key";
    let cfg = base_test_outbound_cfg(secret);
    let srv = PhoenixOutboundServer::new(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = srv.serve_http(listener).await;
    });

    let body = serde_json::to_vec(&json!({
        "from": "alice@elektrine.com",
        "to": ["bob@external.org"],
        "subject": "Stealth HTTP",
        "text_body": "delayed",
        "stealth_send": true,
        "stealth_window_ms": 300_000
    }))
    .unwrap();
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let nonce1 = "stealth-http-nonce-1";
    let sig1 = compute_http_hmac_sha256_hex(
        secret.as_bytes(),
        "POST",
        "/api/v1/send",
        &now_ts,
        nonce1,
        &body,
    );
    let req1 = format!(
        "POST /api/v1/send HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nX-API-Key: {secret}\r\nX-Elektrine-Timestamp: {now_ts}\r\n\
         X-Elektrine-Nonce: {nonce1}\r\nX-Elektrine-Signature: {sig1}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(req1.as_bytes()).await.unwrap();
    sock.write_all(&body).await.unwrap();
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 202 "),
        "expected 202, got: {resp_str}"
    );
    let body_str = resp_str.split("\r\n\r\n").nth(1).unwrap();
    let parsed: JsonValue = serde_json::from_str(body_str).unwrap();
    assert_eq!(parsed["success"], true);
    assert_eq!(parsed["deferred_in_ram"], true);
    assert_eq!(parsed["stealth_deferred"], true);
    assert_eq!(parsed["stealth_window_ms"], 300_000);

    // Check /metrics exposes elektrine_http_api_stealth_deferred_total 1
    let nonce2 = "stealth-http-nonce-2";
    let sig2 =
        compute_http_hmac_sha256_hex(secret.as_bytes(), "GET", "/metrics", &now_ts, nonce2, b"");
    let req2 = format!(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {secret}\r\n\
         X-Elektrine-Timestamp: {now_ts}\r\nX-Elektrine-Nonce: {nonce2}\r\n\
         X-Elektrine-Signature: {sig2}\r\nConnection: close\r\n\r\n"
    );
    let mut sock2 = TcpStream::connect(addr).await.unwrap();
    sock2.write_all(req2.as_bytes()).await.unwrap();
    let mut resp2 = Vec::new();
    sock2.read_to_end(&mut resp2).await.unwrap();
    handle.abort();

    let metrics_str = String::from_utf8_lossy(&resp2);
    assert!(metrics_str.contains("elektrine_http_api_stealth_deferred_total 1"));
    assert!(metrics_str.contains("elektrine_http_api_stealth_cover_sent_total 0"));
}

#[test]
fn stealth_cover_mime_is_bucketed_and_zero_pii() {
    let cover = build_stealth_cover_mime(
        "cover@example.com",
        "sink@relay.example",
        1_700_000_000,
        8192,
    )
    .expect("build cover mime");
    assert_eq!(cover.len(), 8192);
    let text = String::from_utf8_lossy(&cover);
    assert!(text.contains("X-Elektrine-Cover: 1\r\n"));
    assert!(text.contains("From: <cover@example.com>\r\n"));
    assert!(text.contains("To: <sink@relay.example>\r\n"));
    assert!(text.ends_with("\r\n"));
}

#[tokio::test]
async fn builtin_mta_filter_rejects_outbound_executable() {
    let cfg = base_test_outbound_cfg("builtin-filter-key");
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    // Executable attachment is rejected locally with 422
    let err = srv
        .handle_send_payload_outcome(Zeroizing::new(
            json!({
                "from": "alice@elektrine.com",
                "to": ["bob@example.net"],
                "subject": "Invoice",
                "text_body": "See attached",
                "attachments": [{
                    "filename": "invoice.pdf.exe",
                    "content_type": "application/octet-stream",
                    "encoding": "base64",
                    "data": BASE64.encode(b"MZpayload")
                }]
            })
            .to_string()
            .into_bytes(),
        ))
        .await
        .unwrap_err();
    assert_eq!(err.0, 422);
    assert!(err.1.contains("spam filter"));
}

#[tokio::test]
async fn require_dkim_fails_closed_when_domain_key_is_missing() {
    let cfg = base_test_outbound_cfg("require-dkim-key");
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    // Immediate send with require_dkim=true fails with 503 instead of sending unsigned
    let err = srv
        .handle_send_payload_outcome(Zeroizing::new(
            json!({
                "from": "alice@missing-dkim.example",
                "to": ["bob@example.net"],
                "subject": "Enclave DKIM required",
                "text_body": "Must not send unsigned",
                "require_dkim": true
            })
            .to_string()
            .into_bytes(),
        ))
        .await
        .unwrap_err();
    assert_eq!(err.0, 503);
    assert!(err.1.contains("DKIM signing key not loaded"));

    // Stealth deferred send with require_dkim=true also fails closed before queuing
    let stealth_err = srv
        .handle_send_payload_outcome(Zeroizing::new(
            json!({
                "from": "alice@missing-dkim.example",
                "to": ["bob@example.net"],
                "subject": "Stealth enclave DKIM",
                "text_body": "Must not queue without key",
                "stealth_send": true,
                "require_dkim": true
            })
            .to_string()
            .into_bytes(),
        ))
        .await
        .unwrap_err();
    assert_eq!(stealth_err.0, 503);
}

#[tokio::test]
async fn deferred_drop_posts_hmac_signed_provider_event_and_skips_cover_traffic() {
    let webhook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let webhook_addr = webhook_listener.local_addr().unwrap();
    let webhook_secret = "phoenix-webhook-secret-test";

    let captured = tokio::spawn(async move {
        let (mut sock, _) = webhook_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let _ = sock
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
            )
            .await;
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let cfg = base_test_outbound_cfg("outbound-api-key");
    let srv = PhoenixOutboundServer::new(cfg).unwrap();
    srv.set_phoenix_webhook_for_test(
        format!("http://{webhook_addr}/api/mta/provider-event"),
        webhook_secret.to_string(),
    );

    {
        let mut ring = srv.deferral_ring.lock().await;
        let cover_mime = ring
            .encrypt_shared_mime(b"Subject: Cover\r\n\r\ncover\r\n")
            .unwrap();
        ring.push_with_shared_mime_meta(
            "cover@elektrine.com".to_string(),
            "sink@missing-dkim.example".to_string(),
            "missing-dkim.example".to_string(),
            cover_mime,
            0,
            Duration::ZERO,
            true,
            DeferredItemMeta {
                message_id: Some("<cover@elektrine.com>".to_string()),
                trace_id: Some("trace-cover".to_string()),
                require_dkim: true,
                is_cover: true,
            },
        )
        .unwrap();

        let real_mime = ring
            .encrypt_shared_mime(b"Subject: Real\r\n\r\nhello\r\n")
            .unwrap();
        ring.push_with_shared_mime_meta(
            "alice@custom.example".to_string(),
            "bob@external.org".to_string(),
            "custom.example".to_string(),
            real_mime,
            0,
            Duration::ZERO,
            true,
            DeferredItemMeta {
                message_id: Some("<real-123@custom.example>".to_string()),
                trace_id: Some("trace-real-123".to_string()),
                require_dkim: true,
                is_cover: false,
            },
        )
        .unwrap();
    }

    srv.drain_due_deferrals().await;

    let raw_req = tokio::time::timeout(Duration::from_secs(5), captured)
        .await
        .expect("webhook must arrive")
        .unwrap();
    let (headers_part, body_part) = raw_req.split_once("\r\n\r\n").unwrap();
    assert!(headers_part.starts_with("POST /api/mta/provider-event HTTP/1.1\r\n"));
    assert!(headers_part.contains(&format!("X-API-Key: {webhook_secret}")));
    assert!(headers_part.contains(&format!("Authorization: Bearer {webhook_secret}")));

    let ts = headers_part
        .lines()
        .find_map(|l| l.strip_prefix("X-Elektrine-Timestamp: "))
        .expect("timestamp header");
    let nonce = headers_part
        .lines()
        .find_map(|l| l.strip_prefix("X-Elektrine-Nonce: "))
        .expect("nonce header");
    let sig = headers_part
        .lines()
        .find_map(|l| l.strip_prefix("X-Elektrine-Signature: "))
        .expect("signature header");

    let mut signing_input = format!("POST\n/api/mta/provider-event\n{ts}\n{nonce}\n").into_bytes();
    signing_input.extend_from_slice(body_part.as_bytes());
    let expected_sig = HEXLOWER.encode(&hmac_sha256_bytes(
        webhook_secret.as_bytes(),
        &signing_input,
    ));
    assert_eq!(sig, expected_sig);

    let payload: JsonValue = serde_json::from_str(body_part).unwrap();
    assert_eq!(payload["event"], "bounced");
    assert_eq!(payload["recipient"], "bob@external.org");
    assert_eq!(payload["sender_domain"], "custom.example");
    assert_eq!(payload["message_id"], "<real-123@custom.example>");
    assert_eq!(payload["trace_id"], "trace-real-123");
}

#[test]
fn loopback_port_53_dns_uses_tcp_only_to_avoid_systemd_resolved_udp_truncation() {
    use hickory_resolver::config::ProtocolConfig;

    for addr_str in ["127.0.0.53:53", "127.0.0.54:53", "127.0.0.1:53", "[::1]:53"] {
        let addr: SocketAddr = addr_str.parse().unwrap();
        let ns = build_name_server_config(addr);
        assert_eq!(ns.connections.len(), 1, "{addr_str} should use TCP-only");
        assert!(
            matches!(ns.connections[0].protocol, ProtocolConfig::Tcp),
            "{addr_str} must use TCP"
        );
        assert_eq!(ns.connections[0].port, 53);
    }

    for addr_str in ["127.0.0.1:15353", "9.9.9.9:53", "[2620:fe::fe]:53"] {
        let addr: SocketAddr = addr_str.parse().unwrap();
        let ns = build_name_server_config(addr);
        assert_eq!(ns.connections.len(), 2, "{addr_str} should keep UDP+TCP");
        assert!(matches!(ns.connections[0].protocol, ProtocolConfig::Udp));
        assert!(matches!(ns.connections[1].protocol, ProtocolConfig::Tcp));
        assert_eq!(ns.connections[0].port, addr.port());
        assert_eq!(ns.connections[1].port, addr.port());
    }
}

#[tokio::test]
async fn probe_mx_negative_ad_bit_retries_over_tcp_on_malformed_truncated_udp() {
    use hickory_resolver::proto::op::{Message, MessageType, ResponseCode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    // Bind TCP + UDP on the same loopback port so UDP can return a mangled
    // TC=1 packet (like systemd-resolved) and TCP returns the full AD=1 reply.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = tcp_listener.local_addr().unwrap();
    let udp_sock = UdpSocket::bind(dns_addr).await.unwrap();

    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((len, peer)) = udp_sock.recv_from(&mut buf).await
            && len >= 12
        {
            // Craft a malformed truncated UDP packet: QR=1, TC=1 (0x8380),
            // ANCOUNT=4, but truncated body so Message::from_vec fails.
            let mut bad = vec![0u8; 32];
            bad[0] = buf[0];
            bad[1] = buf[1];
            bad[2] = 0x83;
            bad[3] = 0x80;
            bad[6] = 0x00;
            bad[7] = 0x04;
            let _ = udp_sock.send_to(&bad, peer).await;
        }
    });

    let tcp_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = tcp_listener.accept().await {
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).await.is_ok() {
                let qlen = usize::from(u16::from_be_bytes(len_buf));
                let mut qbuf = vec![0u8; qlen];
                if stream.read_exact(&mut qbuf).await.is_ok()
                    && let Ok(req) = Message::from_vec(&qbuf)
                {
                    let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                    resp.metadata.message_type = MessageType::Response;
                    resp.metadata.recursion_desired = req.metadata.recursion_desired;
                    resp.metadata.recursion_available = true;
                    resp.metadata.authentic_data = true;
                    resp.metadata.response_code = ResponseCode::NoError;
                    for q in req.queries {
                        resp.add_query(q);
                    }
                    let wire = resp.to_vec().unwrap();
                    let mut out = Vec::with_capacity(2 + wire.len());
                    out.extend_from_slice(&(wire.len() as u16).to_be_bytes());
                    out.extend_from_slice(&wire);
                    let _ = stream.write_all(&out).await;
                }
            }
        }
    });

    assert!(
        probe_mx_negative_ad_bit(&[dns_addr], "implicit-truncated.example").await,
        "must retry over TCP and return AD=1 after malformed truncated UDP reply"
    );
    let _ = udp_task.await;
    let _ = tcp_task.await;
}

#[tokio::test]
async fn status_and_metrics_expose_clock_sync_and_dns_error_counters() {
    let srv = PhoenixOutboundServer::new(PhoenixOutboundConfig {
        mx_hostname: "mx.elektrine.com".into(),
        primary_domain: "elektrine.com".into(),
        api_key: Zeroizing::new("health-metrics-key".into()),
        dkim_dir: None,
        legacy_dkim_dirs: Vec::new(),
        default_dkim_selector: "default".into(),
        dns_servers: Vec::new(),
        dnssec_validate: false,
        bind_ipv4: None,
        bind_ipv6: None,
        smtp_port_override: None,
    })
    .unwrap();
    srv.metrics.dns_errors_total.store(3, Ordering::Relaxed);
    srv.metrics
        .consecutive_dns_errors
        .store(2, Ordering::Relaxed);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_bg = Arc::clone(&srv);
    tokio::spawn(async move {
        let _ = srv_bg.serve_http(listener).await;
    });

    let (st_code, st_body) =
        raw_http_call(addr, "GET", "/status", Some("health-metrics-key"), None).await;
    assert_eq!(st_code, 200);
    let st_json: JsonValue = serde_json::from_str(&st_body).unwrap();
    assert!(st_json["clock_synced"].is_boolean());
    assert_eq!(st_json["dns_errors_total"], 3);
    assert_eq!(st_json["consecutive_dns_errors"], 2);

    let (m_code, m_body) =
        raw_http_call(addr, "GET", "/metrics", Some("health-metrics-key"), None).await;
    assert_eq!(m_code, 200);
    assert!(m_body.contains("elektrine_http_api_dns_errors_total 3"));
    assert!(m_body.contains("elektrine_http_api_consecutive_dns_errors 2"));
    assert!(m_body.contains("elektrine_clock_synced "));
}
