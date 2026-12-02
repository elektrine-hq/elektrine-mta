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
        rspamd_socket_path: None,
        dns_servers: Vec::new(),
        dnssec_validate: false,
        bind_ipv4: None,
        bind_ipv6: None,
        smtp_port_override: Some(mx_port),
    })
    .unwrap();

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
        rspamd_socket_path: None,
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

    for path in ["/status", "/metrics", "/api/v1/dkim/domains/elektrine.com"] {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: keepalive-api-key\r\nContent-Length: 0\r\n\r\n"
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
        rspamd_socket_path: None,
        dns_servers: Vec::new(),
        dnssec_validate: false,
        bind_ipv4: None,
        bind_ipv6: None,
        smtp_port_override: Some(mx_port),
    })
    .unwrap();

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
        rspamd_socket_path: None,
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

    for (addr, key, path) in [
        (oracle_addr, "mon12-oracle-key", "/api/v1/blind/eval"),
        (full_addr, "mon12-full-key", "/api/v1/oracle/eval"),
    ] {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let over_64k = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {key}\r\nContent-Length: 70000\r\n\r\n"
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
    while let Some((_mf, _rt, mut mime, _att)) = ring.pop_due() {
        zeroize_with_fence(&mut *mime);
    }
}
