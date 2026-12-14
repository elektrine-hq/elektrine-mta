use super::*;

#[test]
fn multi_recipient_all_550_returns_550_not_250() {
    assert_eq!(
        aggregate_webhook_outcomes(&[
            WebhookDeliveryOutcome::PermReject550,
            WebhookDeliveryOutcome::PermReject550,
        ]),
        WebhookDeliveryOutcome::PermReject550
    );
    assert_eq!(
        aggregate_webhook_outcomes(&[
            WebhookDeliveryOutcome::Accepted250,
            WebhookDeliveryOutcome::PermReject550,
        ]),
        WebhookDeliveryOutcome::Accepted250
    );
    assert_eq!(
        aggregate_webhook_outcomes(&[
            WebhookDeliveryOutcome::Accepted250,
            WebhookDeliveryOutcome::TempDefer451,
        ]),
        WebhookDeliveryOutcome::TempDefer451
    );
}

#[test]
fn parses_smtp_null_reverse_path_and_esmtp_params() {
    assert_eq!(parse_smtp_path("<>"), "");
    assert_eq!(parse_smtp_path("<> BODY=8BITMIME SIZE=2048"), "");
    assert_eq!(
        parse_smtp_path("<alice@elektrine.com> SIZE=4096 BODY=8BITMIME"),
        "alice@elektrine.com"
    );
}

#[tokio::test]
async fn end_to_end_smtp_to_mock_phoenix_webhook() {
    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::<JsonValue>::new()));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = phoenix_listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&captured_clone);
            tokio::spawn(async move {
                let (rh, mut wh) = sock.split();
                let mut reader = BufReader::new(rh);
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line).await;
                let mut content_len = 0usize;
                let mut hdr_line = String::new();
                loop {
                    hdr_line.clear();
                    let n = reader.read_line(&mut hdr_line).await.unwrap_or(0);
                    if n == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr_line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                let mut body_bytes = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_bytes).await;
                }
                let body_json: JsonValue =
                    serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));

                if req_line.starts_with("POST /api/mta/verify-recipient") {
                    let email = body_json
                        .get("email")
                        .and_then(|e| e.as_str())
                        .unwrap_or("");
                    if email == "valid@elektrine.com" {
                        let resp = r#"{"exists":true}"#;
                        let _ = wh
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}",
                                    resp.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                    } else {
                        let resp = r#"{"exists":false}"#;
                        let _ = wh
                            .write_all(
                                format!(
                                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\n\r\n{resp}",
                                    resp.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                    }
                } else if req_line.starts_with("POST /api/mta/inbound") {
                    cap.lock().await.push(body_json);
                    let resp = r#"{"status":"success","message_id":42}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                }
            });
        }
    });

    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "test-mta-key".into(),
            None,
            None,
            None,
            false,
            primary,
        )
        .unwrap(),
    );

    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();

    let cfg_srv = Arc::clone(&cfg);
    tokio::spawn(async move {
        let (mut sock, peer) = smtp_listener.accept().await.unwrap();
        sock.write_all(b"220 mx.elektrine.com ESMTP Elektrine-MTA\r\n")
            .await
            .unwrap();
        let (r, mut w) = sock.split();
        let mut reader = BufReader::new(r);
        let mut st = SmtpTxState::new();
        let _ = run_smtp_command_loop(
            &mut reader,
            &mut w,
            peer.ip(),
            false,
            ListenerMode::InboundMx25,
            &cfg_srv,
            &mut st,
        )
        .await;
    });

    let mut client = TcpStream::connect(smtp_addr).await.unwrap();
    let mut line = String::new();
    let (cr, mut cw) = client.split();
    let mut creader = BufReader::new(cr);
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    cw.write_all(b"MAIL FROM:<sender@example.org>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"RCPT TO:<nobody@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("550 "));

    cw.write_all(b"RCPT TO:<valid@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    cw.write_all(
        b"From: Sender <sender@example.org>\r\nTo: valid@elektrine.com\r\nSubject: Hello Rust MX\r\n\r\nBody text.\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"QUIT\r\n").await.unwrap();

    let items = captured.lock().await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["rcpt_to"], "valid@elektrine.com");
    assert_eq!(items[0]["mail_from"], "sender@example.org");
    assert_eq!(items[0]["subject"], "Hello Rust MX");
    assert!(items[0]["raw_base64"].as_str().unwrap().len() > 20);
}

#[tokio::test]
async fn rspamd_clamav_forced_reject_at_zero_score_returns_554() {
    use tokio::net::UnixListener;

    let mut rand_bytes = [0u8; 4];
    getrandom::fill(&mut rand_bytes).unwrap();
    let sock_path = PathBuf::from(format!(
        "/tmp/mta_clam_{}_{:08x}.sock",
        std::process::id(),
        u32::from_ne_bytes(rand_bytes)
    ));
    let _ = std::fs::remove_file(&sock_path);

    let rspamd_listener = UnixListener::bind(&sock_path).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = rspamd_listener.accept().await {
            tokio::spawn(async move {
                let (rh, mut wh) = stream.split();
                let mut reader = BufReader::new(rh);
                let mut content_len = 0usize;
                let mut hdr_line = String::new();
                loop {
                    hdr_line.clear();
                    let n = reader.read_line(&mut hdr_line).await.unwrap_or(0);
                    if n == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr_line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut discard = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut discard).await;
                }
                let body = r#"{"action":"reject","score":0.0,"symbols":{"CLAM_VIRUS":{"name":"CLAM_VIRUS"}}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = wh.write_all(resp.as_bytes()).await;
            });
        }
    });

    let verdict = check_rspamd_verdict(
        &sock_path,
        "198.51.100.42".parse().unwrap(),
        "mail.example.org",
        "attacker@example.org",
        &["valid@elektrine.com"],
        b"Subject: EICAR\r\n\r\nX5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\r\n",
    )
    .await
    .expect("rspamd check should succeed");
    assert!(verdict.reject);
    assert_eq!(verdict.score, 0.0);

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let inbound_hits = Arc::new(tokio::sync::Mutex::new(0usize));
    let inbound_hits_srv = Arc::clone(&inbound_hits);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let hits = Arc::clone(&inbound_hits_srv);
            tokio::spawn(async move {
                let (rh, mut wh) = sock.split();
                let mut reader = BufReader::new(rh);
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line).await;
                let mut content_len = 0usize;
                let mut hdr_line = String::new();
                loop {
                    hdr_line.clear();
                    let n = reader.read_line(&mut hdr_line).await.unwrap_or(0);
                    if n == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr_line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body_bytes = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body_bytes).await;
                }
                if req_line.starts_with("POST /api/mta/verify-recipient") {
                    let resp = r#"{"exists":true}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                } else if req_line.starts_with("POST /api/mta/inbound") {
                    *hits.lock().await += 1;
                    let resp = r#"{"status":"success"}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                }
            });
        }
    });

    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "test-mta-key".into(),
            None,
            None,
            Some(sock_path.clone()),
            false,
            primary,
        )
        .unwrap(),
    );

    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();
    let cfg_srv = Arc::clone(&cfg);
    tokio::spawn(async move {
        let (mut sock, peer) = smtp_listener.accept().await.unwrap();
        sock.write_all(b"220 mx.elektrine.com ESMTP Elektrine-MTA\r\n")
            .await
            .unwrap();
        let (r, mut w) = sock.split();
        let mut reader = BufReader::new(r);
        let mut st = SmtpTxState::new();
        let _ = run_smtp_command_loop(
            &mut reader,
            &mut w,
            peer.ip(),
            false,
            ListenerMode::InboundMx25,
            &cfg_srv,
            &mut st,
        )
        .await;
    });

    let mut client = TcpStream::connect(smtp_addr).await.unwrap();
    let mut line = String::new();
    let (cr, mut cw) = client.split();
    let mut creader = BufReader::new(cr);
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    cw.write_all(b"MAIL FROM:<attacker@example.org>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"RCPT TO:<valid@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    cw.write_all(
        b"From: Attacker <attacker@example.org>\r\nTo: valid@elektrine.com\r\nSubject: Malware\r\n\r\nEICAR\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("554 "),
        "expected SMTP 554 rejection on CLAM_VIRUS verdict, got: {line}"
    );

    cw.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(*inbound_hits.lock().await, 0);
    let _ = std::fs::remove_file(&sock_path);
}

#[test]
fn authenticated_raw_headers_block_smuggling_and_spoof() {
    let (from, sender) = validate_authenticated_raw_headers(
        b"From: Alice Example <alice@elektrine.com>\r\nSender: alice@elektrine.com\r\nTo: bob@example.org\r\nSubject: Hi\r\n\r\nBody\r\n",
    )
    .unwrap();
    assert_eq!(from, "alice@elektrine.com");
    assert_eq!(sender.as_deref(), Some("alice@elektrine.com"));

    let (from2, sender2) = validate_authenticated_raw_headers(
        b"From: \"Alice, Inc.\" <alice.alias@custom.org>\r\nSubject: Test\r\n\r\nBody\r\n",
    )
    .unwrap();
    assert_eq!(from2, "alice.alias@custom.org");
    assert!(sender2.is_none());

    assert!(
        validate_authenticated_raw_headers(
            b"From: alice@elektrine.com\rFrom: ceo@elektrine.com\r\nSubject: Spoof\r\n\r\nBody\r\n"
        )
        .is_err()
    );

    assert!(validate_authenticated_raw_headers(b"To: bob@example.org\r\n\r\nBody\r\n").is_err());

    assert!(
        validate_authenticated_raw_headers(
            b"From: alice@elektrine.com\r\nFrom: ceo@elektrine.com\r\n\r\nBody\r\n"
        )
        .is_err()
    );

    assert!(
        validate_authenticated_raw_headers(b"From : ceo@elektrine.com\r\n\r\nBody\r\n").is_err()
    );

    assert!(
        validate_authenticated_raw_headers(
            b"From: alice@elektrine.com\r\nSender: alice@elektrine.com\r\nSender: ceo@elektrine.com\r\n\r\nBody\r\n"
        )
        .is_err()
    );

    assert!(extract_strict_raw_addr_spec("\"<ceo@elektrine.com>\" <alice@elektrine.com>").is_err());
    assert!(extract_strict_raw_addr_spec("<ceo@elektrine.com> <alice@elektrine.com>").is_err());

    assert!(extract_strict_raw_addr_spec("ceo@elektrine.com <alice@elektrine.com>").is_err());
    assert!(extract_strict_raw_addr_spec("alice@elektrine.com, ceo@elektrine.com").is_err());
    assert!(extract_strict_raw_addr_spec("Team: alice@elektrine.com;").is_err());

    assert!(
        extract_strict_raw_addr_spec(
            "<alice@elektrine.com> =?utf-8?b?PGNlbyZAZWxla3RyaW5lLmNvbT4=?="
        )
        .is_err()
    );
    assert!(extract_strict_raw_addr_spec("=?utf-8?q?alice=40elektrine.com?=").is_err());
}

#[tokio::test]
async fn inbound_strips_forged_auth_results_and_sends_verdict() {
    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let captured_srv = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let cap = Arc::clone(&captured_srv);
            tokio::spawn(async move {
                let (rh, mut wh) = sock.split();
                let mut reader = BufReader::new(rh);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut content_len = 0usize;
                let mut hdr_line = String::new();
                loop {
                    hdr_line.clear();
                    let n = reader.read_line(&mut hdr_line).await.unwrap_or(0);
                    if n == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr_line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                let mut body_bytes = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut body_bytes).await.unwrap();
                }
                let body_json: serde_json::Value =
                    serde_json::from_slice(&body_bytes).unwrap_or_default();

                if req_line.starts_with("POST /api/mta/verify-recipient") {
                    let resp = r#"{"exists":true}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                } else if req_line.starts_with("POST /api/mta/inbound") {
                    cap.lock().await.push(body_json);
                    let resp = r#"{"status":"success","message_id":99}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                }
            });
        }
    });

    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    primary.insert("tenant.example".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "test-mta-key".into(),
            None,
            None,
            None,
            false,
            primary,
        )
        .unwrap(),
    );

    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();
    let cfg_srv = Arc::clone(&cfg);
    tokio::spawn(async move {
        let (mut sock, peer) = smtp_listener.accept().await.unwrap();
        sock.write_all(b"220 mx.elektrine.com ESMTP Elektrine-MTA\r\n")
            .await
            .unwrap();
        let (r, mut w) = sock.split();
        let mut reader = BufReader::new(r);
        let mut st = SmtpTxState::new();
        let _ = run_smtp_command_loop(
            &mut reader,
            &mut w,
            peer.ip(),
            false,
            ListenerMode::InboundMx25,
            &cfg_srv,
            &mut st,
        )
        .await;
    });

    let mut client = TcpStream::connect(smtp_addr).await.unwrap();
    let (cr, mut cw) = client.split();
    let mut creader = BufReader::new(cr);
    let mut line = String::new();
    creader.read_line(&mut line).await.unwrap();

    cw.write_all(b"MAIL FROM:<attacker@evil.example>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();

    cw.write_all(b"RCPT TO:<user@tenant.example>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();

    cw.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();

    cw.write_all(
        concat!(
            "Authentication-Results: mx.elektrine.com;\r\n",
            "\tspf=pass; dkim=pass; dmarc=pass\r\n",
            "Authentication-Results: tenant.example; spf=pass; dmarc=pass\r\n",
            "ARC-Authentication-Results: i=1; sub.elektrine.com; dmarc=pass\r\n",
            "Authentication-Results: mx.upstream.org; spf=pass\r\n",
            "From: Attacker <attacker@evil.example>\r\n",
            "To: user@tenant.example\r\n",
            "Subject: Spoofed Auth-Results\r\n",
            "\r\n",
            "Body\r\n",
            ".\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));
    cw.write_all(b"QUIT\r\n").await.unwrap();

    let items = captured.lock().await;
    assert_eq!(items.len(), 1);
    let payload = &items[0];

    assert_eq!(payload["spf"], "none");
    assert_eq!(payload["dkim"], "none");
    assert_eq!(payload["dmarc"], "none");

    assert_eq!(
        payload["headers"]["Authentication-Results"],
        "mx.upstream.org; spf=pass"
    );
    assert!(
        payload["headers"]
            .get("ARC-Authentication-Results")
            .is_none()
    );
    assert!(
        payload["headers"]
            .get("arc-authentication-results")
            .is_none()
    );

    let raw_decoded = String::from_utf8(
        BASE64
            .decode(payload["raw_base64"].as_str().unwrap().as_bytes())
            .unwrap(),
    )
    .unwrap();
    assert!(!raw_decoded.contains("mx.elektrine.com"));
    assert!(!raw_decoded.contains("Authentication-Results: tenant.example"));
    assert!(!raw_decoded.contains("sub.elektrine.com"));
    assert!(raw_decoded.contains("Authentication-Results: mx.upstream.org; spf=pass"));
}

#[tokio::test]
async fn data_rejects_asymmetric_dot_smuggling_and_closes() {
    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let inbound_hits = Arc::new(tokio::sync::Mutex::new(0usize));
    let inbound_hits_srv = Arc::clone(&inbound_hits);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let hits = Arc::clone(&inbound_hits_srv);
            tokio::spawn(async move {
                let (rh, mut wh) = sock.split();
                let mut reader = BufReader::new(rh);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut content_len = 0usize;
                let mut hdr_line = String::new();
                loop {
                    hdr_line.clear();
                    let n = reader.read_line(&mut hdr_line).await.unwrap_or(0);
                    if n == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr_line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut discard = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut discard).await;
                }
                if req_line.starts_with("POST /api/mta/verify-recipient") {
                    let resp = r#"{"exists":true}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                } else if req_line.starts_with("POST /api/mta/inbound") {
                    *hits.lock().await += 1;
                    let resp = r#"{"status":"success"}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                }
            });
        }
    });

    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "test-mta-key".into(),
            None,
            None,
            None,
            false,
            primary,
        )
        .unwrap(),
    );

    let smuggling_payloads: [&[u8]; 4] = [
        b"From: a@example.org\r\nSubject: S1\r\n\r\nBody\n.\r\nMAIL FROM:<smuggled@elektrine.com>\r\n.\r\n",
        b"From: a@example.org\r\nSubject: S2\r\n\r\nBody\n.\nMAIL FROM:<smuggled@elektrine.com>\r\n.\r\n",
        b"From: a@example.org\r\nSubject: S3\r\n\r\nBody\r\n.\nMAIL FROM:<smuggled@elektrine.com>\r\n.\r\n",
        b"From: a@example.org\r\nSubject: S4\r\n\r\nBody\r.\r\nMAIL FROM:<smuggled@elektrine.com>\r\n.\r\n",
    ];

    for payload in smuggling_payloads {
        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();
        let cfg_srv = Arc::clone(&cfg);
        tokio::spawn(async move {
            let (mut sock, peer) = smtp_listener.accept().await.unwrap();
            sock.write_all(b"220 mx.elektrine.com ESMTP Elektrine-MTA\r\n")
                .await
                .unwrap();
            let (r, mut w) = sock.split();
            let mut reader = BufReader::new(r);
            let mut st = SmtpTxState::new();
            let _ = run_smtp_command_loop(
                &mut reader,
                &mut w,
                peer.ip(),
                false,
                ListenerMode::InboundMx25,
                &cfg_srv,
                &mut st,
            )
            .await;
        });

        let mut client = TcpStream::connect(smtp_addr).await.unwrap();
        let (cr, mut cw) = client.split();
        let mut creader = BufReader::new(cr);
        let mut line = String::new();
        creader.read_line(&mut line).await.unwrap();

        cw.write_all(b"MAIL FROM:<attacker@example.org>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();

        cw.write_all(b"RCPT TO:<valid@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();

        cw.write_all(b"DATA\r\n").await.unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("354 "));

        cw.write_all(payload).await.unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("550 5.6.11"),
            "expected 550 5.6.11 bare CR/LF rejection, got: {line}"
        );

        line.clear();
        let next_n = creader.read_line(&mut line).await.unwrap();
        assert_eq!(
            next_n, 0,
            "session must close immediately after smuggling attempt, got extra reply: {line}"
        );
    }

    assert_eq!(
        *inbound_hits.lock().await,
        0,
        "smuggled messages must never be delivered to Phoenix"
    );
}

#[tokio::test]
async fn data_enforces_line_limit_and_overflow_abort() {
    let cfg = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        "http://127.0.0.1:1".into(),
        "test-key".into(),
        None,
        None,
        None,
        false,
        ["elektrine.com".to_string()].into_iter().collect(),
    )
    .unwrap();
    let mut state = SmtpTxState::new();
    state.helo = "mail.example.org".into();
    state.mail_from = Some("sender@example.org".into());
    state.recipients = vec!["alice@elektrine.com".into()];

    let mut overlong = b"From: sender@example.org\r\n\r\n".to_vec();
    overlong.extend(std::iter::repeat_n(b'A', MAX_SMTP_DATA_LINE_BYTES + 64));
    overlong.extend_from_slice(b"\r\nTRAILING-UNREAD\r\n.\r\n");
    let mut cursor = std::io::Cursor::new(overlong);
    let mut reader = BufReader::new(&mut cursor);
    let res =
        ingest_and_forward_to_phoenix(&mut reader, "198.51.100.5".parse().unwrap(), &cfg, &state)
            .await;
    assert!(
        matches!(res, Err(AirlockError::MessageTooLarge552)),
        "expected MessageTooLarge552 for oversized DATA line, got: {res:?}"
    );

    let chunk_line = format!("{}\r\n", "B".repeat(16_384));
    let lines_needed = (MAX_PHOENIX_DATA_BYTES / chunk_line.len()) + 5;
    let mut stream_data = Vec::with_capacity(lines_needed * chunk_line.len() + 65_536);
    stream_data.extend_from_slice(b"From: sender@example.org\r\n\r\n");
    for _ in 0..lines_needed {
        stream_data.extend_from_slice(chunk_line.as_bytes());
    }
    let extra_trailing_len = 1_048_576usize;
    stream_data.extend(std::iter::repeat_n(b'Z', extra_trailing_len));
    let total_len = stream_data.len();

    let mut cursor2 = std::io::Cursor::new(stream_data);
    let mut reader2 = BufReader::new(&mut cursor2);
    let res2 =
        ingest_and_forward_to_phoenix(&mut reader2, "198.51.100.5".parse().unwrap(), &cfg, &state)
            .await;
    assert!(
        matches!(res2, Err(AirlockError::MessageTooLarge552)),
        "expected MessageTooLarge552 on total size overflow, got: {res2:?}"
    );
    drop(reader2);
    let bytes_consumed = cursor2.position() as usize;
    assert!(
        bytes_consumed < total_len - extra_trailing_len / 2,
        "overflow must abort immediately instead of draining unlimited bytes (consumed {bytes_consumed} / {total_len})"
    );
}

#[tokio::test]
async fn smtp_loop_closes_on_mid_data_error_no_smuggling() {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    struct MidDataFaultReader {
        pre_fault: Vec<u8>,
        pos: usize,
        faulted: bool,
        read_after_fault: Arc<AtomicBool>,
    }

    impl AsyncRead for MidDataFaultReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos < self.pre_fault.len() {
                let avail = self.pre_fault.len() - self.pos;
                let take = avail.min(buf.remaining());
                buf.put_slice(&self.pre_fault[self.pos..self.pos + take]);
                self.pos += take;
                return Poll::Ready(Ok(()));
            }
            if !self.faulted {
                self.faulted = true;
                return Poll::Ready(Err(io::Error::other("injected mid-DATA read failure")));
            }
            self.read_after_fault.store(true, AtomicOrdering::SeqCst);
            let smuggled = b"NOOP\r\nQUIT\r\n";
            let take = smuggled.len().min(buf.remaining());
            buf.put_slice(&smuggled[..take]);
            Poll::Ready(Ok(()))
        }
    }

    let cfg = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        "http://127.0.0.1:1".into(),
        "test-key".into(),
        None,
        None,
        None,
        false,
        ["elektrine.com".to_string()].into_iter().collect(),
    )
    .unwrap();

    let mut state = SmtpTxState::new();
    state.helo = "mail.example.org".into();
    state.mail_from = Some("sender@example.org".into());
    state.recipients = vec!["victim@elektrine.com".into()];

    let read_after_fault = Arc::new(AtomicBool::new(false));
    let fault_reader = MidDataFaultReader {
        pre_fault: b"DATA\r\nSubject: Partial\r\n\r\nhello world\r\n".to_vec(),
        pos: 0,
        faulted: false,
        read_after_fault: Arc::clone(&read_after_fault),
    };
    let mut reader = BufReader::new(fault_reader);
    let mut out_wire: Vec<u8> = Vec::new();

    run_smtp_command_loop(
        &mut reader,
        &mut out_wire,
        "198.51.100.30".parse().unwrap(),
        true,
        ListenerMode::InboundMx25,
        &cfg,
        &mut state,
    )
    .await
    .expect("run_smtp_command_loop must exit cleanly after 451 on mid-DATA error");

    assert!(state.mail_from.is_none());
    assert!(state.recipients.is_empty());
    assert!(
        !read_after_fault.load(AtomicOrdering::SeqCst),
        "command loop must close immediately after mid-DATA 451 instead of reading pipelined bytes"
    );
    let wire_str = String::from_utf8(out_wire).expect("valid utf-8 SMTP reply");
    assert_eq!(
        wire_str,
        "354 End data with <CR><LF>.<CR><LF>\r\n451 4.3.0 Temporary processing error\r\n"
    );
}

#[tokio::test]
async fn rspamd_unreachable_returns_451_and_rejects_bare_cr() {
    let missing_sock = PathBuf::from(format!(
        "/tmp/mta_missing_rspamd_{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&missing_sock);

    let direct_err = check_rspamd_verdict(
        &missing_sock,
        "198.51.100.10".parse().unwrap(),
        "mail.example.org",
        "sender@example.org",
        &["valid@elektrine.com"],
        b"Subject: Test\r\n\r\nhello\r\n",
    )
    .await
    .expect_err("unreachable Rspamd socket must fail closed");
    assert!(matches!(direct_err, AirlockError::RspamdIpc(_)));

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let inbound_hits = Arc::new(tokio::sync::Mutex::new(0usize));
    let inbound_hits_srv = Arc::clone(&inbound_hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let hits = Arc::clone(&inbound_hits_srv);
            tokio::spawn(async move {
                let (rh, mut wh) = sock.split();
                let mut reader = BufReader::new(rh);
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line).await;
                let mut content_len = 0usize;
                let mut hdr_line = String::new();
                loop {
                    hdr_line.clear();
                    let n = reader.read_line(&mut hdr_line).await.unwrap_or(0);
                    if n == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr_line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut discard = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut discard).await;
                }
                let resp = if req_line.contains("/api/mta/verify-recipient") {
                    r#"{"exists":true}"#
                } else if req_line.contains("/api/mta/inbound") {
                    *hits.lock().await += 1;
                    r#"{"ok":true}"#
                } else {
                    r#"{"domains":["elektrine.com"]}"#
                };
                let _ = wh
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}",
                            resp.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });

    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "test-mta-key".into(),
            None,
            None,
            Some(missing_sock),
            false,
            primary,
        )
        .unwrap()
        .with_rspamd_fail_open(false),
    );

    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();
    let cfg_srv = Arc::clone(&cfg);
    tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, peer) = smtp_listener.accept().await.unwrap();
            let cfg_conn = Arc::clone(&cfg_srv);
            tokio::spawn(async move {
                sock.write_all(b"220 mx.elektrine.com ESMTP Elektrine-MTA\r\n")
                    .await
                    .unwrap();
                let (r, mut w) = sock.split();
                let mut reader = BufReader::new(r);
                let mut st = SmtpTxState::new();
                let _ = run_smtp_command_loop(
                    &mut reader,
                    &mut w,
                    peer.ip(),
                    false,
                    ListenerMode::InboundMx25,
                    &cfg_conn,
                    &mut st,
                )
                .await;
            });
        }
    });

    let mut client = TcpStream::connect(smtp_addr).await.unwrap();
    let (cr, mut cw) = client.split();
    let mut creader = BufReader::new(cr);
    let mut line = String::new();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    cw.write_all(b"EHLO sender.example.org\r\n").await.unwrap();
    loop {
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        if line.starts_with("250 ") {
            break;
        }
    }
    cw.write_all(b"MAIL FROM:<sender@example.org>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"RCPT TO:<valid@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    cw.write_all(b"From: sender@example.org\r\nTo: valid@elektrine.com\r\nSubject: Scan Fail\r\n\r\nBody\r\n.\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("451 4.3.0 Temporary content scan failure"),
        "expected 451 temporary content scan failure, got: {line}"
    );
    assert_eq!(*inbound_hits.lock().await, 0);

    let mut client2 = TcpStream::connect(smtp_addr).await.unwrap();
    let (cr2, mut cw2) = client2.split();
    let mut creader2 = BufReader::new(cr2);
    line.clear();
    creader2.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    cw2.write_all(b"EHLO evil.example\rMAIL FROM:<a@b>\r\n")
        .await
        .unwrap();
    line.clear();
    creader2.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("500 5.5.1 Bare CR"),
        "expected 500 bare CR rejection, got: {line}"
    );
}

#[tokio::test]
async fn rcpt_dedup_multi_rcpt_rspamd_chunked_and_caps() {
    assert_eq!(
        smtp_command_prefix("AUTH PLAIN dXNlcjpzZWNyZXRwYXNz"),
        "AUTH "
    );
    assert_eq!(smtp_command_prefix("mail from:<a@b>"), "MAIL FROM:");
    assert_eq!(smtp_command_prefix("rcpt to:<a@b>"), "RCPT TO:");

    let rspamd_sock = PathBuf::from(format!(
        "/tmp/mta_med4_{}.sock",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    ));
    let _ = std::fs::remove_file(&rspamd_sock);
    let rspamd_listener = tokio::net::UnixListener::bind(&rspamd_sock).unwrap();
    let seen_rspamd_rcpts = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_rspamd_rcpts_srv = Arc::clone(&seen_rspamd_rcpts);
    tokio::spawn(async move {
        while let Ok((mut usock, _)) = rspamd_listener.accept().await {
            let rcpts_cap = Arc::clone(&seen_rspamd_rcpts_srv);
            tokio::spawn(async move {
                let (ur, mut uw) = usock.split();
                let mut br = BufReader::new(ur);
                let mut clen = 0usize;
                let mut rcpts = Vec::new();
                loop {
                    let mut l = String::new();
                    let n = br.read_line(&mut l).await.unwrap_or(0);
                    if n == 0 || l == "\r\n" || l == "\n" {
                        break;
                    }
                    if let Some((k, v)) = l.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            clen = v.trim().parse().unwrap_or(0);
                        } else if k.trim().eq_ignore_ascii_case("rcpt") {
                            rcpts.push(v.trim().to_string());
                        }
                    }
                }
                if clen > 0 {
                    let mut discard = vec![0u8; clen];
                    let _ = br.read_exact(&mut discard).await;
                }
                *rcpts_cap.lock().await = rcpts;
                // >64 KiB chunked JSON response (tests MED-4 raised cap + chunked decoder)
                let pad = "x".repeat(80_000);
                let body = format!(
                    r#"{{"action":"no action","score":0.5,"pad":"{pad}","symbols":{{"R_SPF_ALLOW":{{}}}}}}"#
                );
                let chunk = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}"
                );
                let _ = uw.write_all(resp.as_bytes()).await;
            });
        }
    });

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let delivered_rcpts = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let delivered_rcpts_srv = Arc::clone(&delivered_rcpts);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let deliv = Arc::clone(&delivered_rcpts_srv);
            tokio::spawn(async move {
                let (rh, mut wh) = sock.split();
                let mut reader = BufReader::new(rh);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut clen = 0usize;
                loop {
                    let mut h = String::new();
                    let n = reader.read_line(&mut h).await.unwrap_or(0);
                    if n == 0 || h == "\r\n" || h == "\n" {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        clen = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; clen];
                if clen > 0 {
                    let _ = reader.read_exact(&mut body).await;
                }
                let j: JsonValue = serde_json::from_slice(&body).unwrap_or_default();
                if req_line.starts_with("POST /api/mta/verify-recipient") {
                    let email = j["email"].as_str().unwrap_or("");
                    let exists = matches!(email, "a@elektrine.com" | "b@elektrine.com");
                    let resp = if exists {
                        r#"{"exists":true}"#
                    } else {
                        r#"{"exists":false}"#
                    };
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                } else if req_line.starts_with("POST /api/mta/inbound") {
                    if let Some(r) = j["rcpt_to"].as_str() {
                        deliv.lock().await.push(r.to_string());
                    }
                    let resp = r#"{"ok":true}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                } else if req_line.starts_with("GET /api/mta/domains") {
                    let resp = r#"{"domains":["elektrine.com"]}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                                resp.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                }
            });
        }
    });

    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "k".into(),
            None,
            None,
            Some(rspamd_sock.clone()),
            false,
            primary,
        )
        .unwrap(),
    );

    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();
    let cfg_srv = Arc::clone(&cfg);
    tokio::spawn(async move {
        while let Ok((mut sock, peer)) = smtp_listener.accept().await {
            let cfg_c = Arc::clone(&cfg_srv);
            tokio::spawn(async move {
                let _ = sock
                    .write_all(b"220 mx.elektrine.com ESMTP Elektrine-MTA\r\n")
                    .await;
                let (r, mut w) = sock.split();
                let mut reader = BufReader::new(r);
                let mut st = SmtpTxState::new();
                let _ = run_smtp_command_loop(
                    &mut reader,
                    &mut w,
                    peer.ip(),
                    false,
                    ListenerMode::InboundMx25,
                    &cfg_c,
                    &mut st,
                )
                .await;
            });
        }
    });

    // Session 1: Control-char rejection + duplicate RCPT dedup + multi-Rcpt Rspamd + >64 KiB chunked Rspamd
    {
        let mut client = TcpStream::connect(smtp_addr).await.unwrap();
        let (cr, mut cw) = client.split();
        let mut creader = BufReader::new(cr);
        let mut line = String::new();
        creader.read_line(&mut line).await.unwrap();

        // NUL byte in EHLO must be rejected with 501
        cw.write_all(b"EHLO bad\x00host.example\r\n").await.unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("501 "),
            "expected 501 on NUL in EHLO, got {line}"
        );

        cw.write_all(b"EHLO good.example\r\n").await.unwrap();
        loop {
            line.clear();
            creader.read_line(&mut line).await.unwrap();
            if line.starts_with("250 ") {
                break;
            }
        }

        // NUL byte in MAIL FROM must be rejected with 501
        cw.write_all(b"MAIL FROM:<bad\x00@example.org>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("501 "),
            "expected 501 on NUL in MAIL FROM, got {line}"
        );

        cw.write_all(b"MAIL FROM:<sender@example.org>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        // Duplicate RCPT TO (with case variation) must dedup
        for rcpt in [
            "RCPT TO:<a@elektrine.com>\r\n",
            "RCPT TO:<A@Elektrine.COM>\r\n",
            "RCPT TO:<a@elektrine.com>\r\n",
            "RCPT TO:<b@elektrine.com>\r\n",
        ] {
            cw.write_all(rcpt.as_bytes()).await.unwrap();
            line.clear();
            creader.read_line(&mut line).await.unwrap();
            assert!(
                line.starts_with("250 "),
                "unexpected reply for {rcpt}: {line}"
            );
        }

        cw.write_all(b"DATA\r\n").await.unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("354 "));
        cw.write_all(
            b"From: sender@example.org\r\nTo: a@elektrine.com\r\nSubject: Multi\r\n\r\nHi\r\n.\r\n",
        )
        .await
        .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("250 "),
            "expected 250 with >64KiB chunked Rspamd, got {line}"
        );

        assert_eq!(
            *seen_rspamd_rcpts.lock().await,
            vec!["a@elektrine.com".to_string(), "b@elektrine.com".to_string()],
            "Rspamd must receive Rcpt header for every deduplicated recipient"
        );
        assert_eq!(
            *delivered_rcpts.lock().await,
            vec!["a@elektrine.com".to_string(), "b@elektrine.com".to_string()],
            "duplicate RCPT TO must only deliver once per unique recipient"
        );
    }

    // Session 2: Header block > 256 KiB returns 552
    {
        let mut client = TcpStream::connect(smtp_addr).await.unwrap();
        let (cr, mut cw) = client.split();
        let mut creader = BufReader::new(cr);
        let mut line = String::new();
        creader.read_line(&mut line).await.unwrap();
        cw.write_all(b"MAIL FROM:<s@example.org>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        cw.write_all(b"RCPT TO:<a@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        cw.write_all(b"DATA\r\n").await.unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("354 "));

        let hdr_line = format!("X-Pad: {}\r\n", "A".repeat(900));
        for _ in 0..320 {
            if cw.write_all(hdr_line.as_bytes()).await.is_err() {
                break;
            }
        }
        let _ = cw.write_all(b"\r\nBody\r\n.\r\n").await;
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("552 "),
            "oversized >256 KiB header block must return 552, got {line}"
        );
    }

    // Session 3: >20 failed RCPT TO attempts disconnects with 421
    {
        let mut client = TcpStream::connect(smtp_addr).await.unwrap();
        let (cr, mut cw) = client.split();
        let mut creader = BufReader::new(cr);
        let mut line = String::new();
        creader.read_line(&mut line).await.unwrap();
        cw.write_all(b"MAIL FROM:<s@example.org>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        for i in 1..=MAX_SMTP_FAILED_RCPTS {
            cw.write_all(format!("RCPT TO:<missing{i}@elektrine.com>\r\n").as_bytes())
                .await
                .unwrap();
            line.clear();
            creader.read_line(&mut line).await.unwrap();
            if i < MAX_SMTP_FAILED_RCPTS {
                assert!(
                    line.starts_with("550 "),
                    "attempt {i} expected 550, got {line}"
                );
            } else {
                assert!(
                    line.starts_with("421 4.7.0 Too many failed recipient attempts"),
                    "attempt {i} expected 421 lockout, got {line}"
                );
            }
        }
    }

    let _ = std::fs::remove_file(&rspamd_sock);
}

#[tokio::test]
async fn builtin_mta_filter_rejects_inbound_executable_without_rspamd_socket() {
    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let inbound_hits = Arc::new(tokio::sync::Mutex::new(0usize));
    let inbound_hits_srv = Arc::clone(&inbound_hits);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let hits = Arc::clone(&inbound_hits_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /api/mta/verify-recipient") {
                    r#"{"exists":true}"#
                } else {
                    *hits.lock().await += 1;
                    r#"{"ok":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let filter = Arc::new(
        mta_filter::MailFilter::new(mta_filter::FilterConfig::local_only("mx.elektrine.com"))
            .unwrap(),
    );
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "test-mta-key".into(),
            None,
            None,
            None,
            false,
            primary,
        )
        .unwrap()
        .with_builtin_filter(filter),
    );

    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();
    let cfg_srv = Arc::clone(&cfg);
    tokio::spawn(async move {
        if let Ok((mut sock, peer)) = smtp_listener.accept().await {
            let _ = sock
                .write_all(b"220 mx.elektrine.com ESMTP Elektrine-MTA\r\n")
                .await;
            let (r, mut w) = sock.split();
            let mut reader = BufReader::new(r);
            let mut st = SmtpTxState::new();
            let _ = run_smtp_command_loop(
                &mut reader,
                &mut w,
                peer.ip(),
                false,
                ListenerMode::InboundMx25,
                &cfg_srv,
                &mut st,
            )
            .await;
        }
    });

    let mut client = TcpStream::connect(smtp_addr).await.unwrap();
    let (cr, mut cw) = client.split();
    let mut creader = BufReader::new(cr);
    let mut line = String::new();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    cw.write_all(b"EHLO mail.sender.example\r\n").await.unwrap();
    loop {
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        if line.starts_with("250 ") {
            break;
        }
    }
    cw.write_all(b"MAIL FROM:<a@sender.example>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"RCPT TO:<bob@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    cw.write_all(
        b"From: a@sender.example\r\nTo: bob@elektrine.com\r\nSubject: Bad\r\n\
          Content-Type: application/octet-stream\r\n\
          Content-Disposition: attachment; filename=\"virus.exe\"\r\n\r\n\
          MZpayload\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("554 5.7.1 Message rejected as spam"),
        "expected 554 spam reject from builtin mta-filter, got: {line}"
    );
    assert_eq!(*inbound_hits.lock().await, 0);
}
