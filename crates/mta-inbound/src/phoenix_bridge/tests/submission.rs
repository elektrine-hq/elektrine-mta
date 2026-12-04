use super::*;

#[tokio::test]
async fn port25_disables_auth_even_under_tls() {
    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            "http://127.0.0.1:9".into(),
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
            true,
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
    assert!(line.starts_with("220 "));

    cw.write_all(b"EHLO external.example.org\r\n")
        .await
        .unwrap();
    let mut ehlo_lines = Vec::new();
    loop {
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        ehlo_lines.push(line.clone());
        if line.starts_with("250 ") {
            break;
        }
    }
    assert!(
        !ehlo_lines.iter().any(|l| l.contains("AUTH")),
        "Port 25 EHLO must never advertise AUTH even over TLS: {ehlo_lines:?}"
    );

    let creds_b64 = BASE64.encode(b"\0alice@elektrine.com\0secret");
    cw.write_all(format!("AUTH PLAIN {creds_b64}\r\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("503 "),
        "expected 503 on Port 25 AUTH, got: {line}"
    );

    cw.write_all(b"QUIT\r\n").await.unwrap();
}

#[tokio::test]
async fn submission_enforces_auth_cap_and_sender_ownership() {
    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();

    let outbound_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outbound_addr = outbound_listener.local_addr().unwrap();

    let auth_requests = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let auth_requests_srv = Arc::clone(&auth_requests);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let auth_cap = Arc::clone(&auth_requests_srv);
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

                if req_line.starts_with("POST /api/mta/auth") {
                    auth_cap.lock().await.push(body_json.clone());
                    let ok = body_json["username"] == "alice"
                        && body_json["password"] == "good-app-pass";
                    let resp = if ok {
                        r#"{"authenticated":true,"allowed_senders":["alice@elektrine.com","alias@elektrine.com"]}"#
                    } else {
                        r#"{"authenticated":false}"#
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
                }
            });
        }
    });

    let outbound_deliveries = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let outbound_deliveries_srv = Arc::clone(&outbound_deliveries);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = outbound_listener.accept().await {
            let out_cap = Arc::clone(&outbound_deliveries_srv);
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
                if req_line.starts_with("POST /api/v1/send") {
                    let body_json: serde_json::Value =
                        serde_json::from_slice(&body_bytes).unwrap_or_default();
                    out_cap.lock().await.push(body_json);
                    let resp = r#"{"status":"delivered"}"#;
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
            Some(format!("http://{outbound_addr}")),
            Some("test-outbound-token".into()),
            None,
            false,
            primary,
        )
        .unwrap(),
    );

    {
        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();
        let cfg_srv = Arc::clone(&cfg);
        tokio::spawn(async move {
            let (mut sock, _) = smtp_listener.accept().await.unwrap();
            sock.write_all(b"220 mx.elektrine.com ESMTP Elektrine-MTA\r\n")
                .await
                .unwrap();
            let (r, mut w) = sock.split();
            let mut reader = BufReader::new(r);
            let mut st = SmtpTxState::new();
            let _ = run_smtp_command_loop(
                &mut reader,
                &mut w,
                "203.0.113.77".parse().unwrap(),
                true,
                ListenerMode::SubmissionStartTls587,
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
        assert!(line.starts_with("220 "));

        let bad_b64 = BASE64.encode(b"\0alice\0wrong-pass");
        for attempt in 1..=5 {
            cw.write_all(format!("AUTH PLAIN {bad_b64}\r\n").as_bytes())
                .await
                .unwrap();
            line.clear();
            creader.read_line(&mut line).await.unwrap();
            if attempt < 5 {
                assert!(
                    line.starts_with("535 "),
                    "attempt {attempt} expected 535, got {line}"
                );
            } else {
                assert!(
                    line.starts_with("421 4.7.0 Too many failed authentication attempts"),
                    "attempt 5 expected 421 lockout, got {line}"
                );
            }
        }

        line.clear();
        let eof_bytes = creader.read_line(&mut line).await.unwrap();
        assert_eq!(
            eof_bytes, 0,
            "expected connection closed after 5th failed AUTH"
        );

        let logged = auth_requests.lock().await;
        assert_eq!(logged.len(), 5);
        assert_eq!(logged[0]["client_ip"], "203.0.113.77");
    }

    {
        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();
        let cfg_srv = Arc::clone(&cfg);
        tokio::spawn(async move {
            let (mut sock, _) = smtp_listener.accept().await.unwrap();
            sock.write_all(b"220 mx.elektrine.com ESMTP Elektrine-MTA\r\n")
                .await
                .unwrap();
            let (r, mut w) = sock.split();
            let mut reader = BufReader::new(r);
            let mut st = SmtpTxState::new();
            let _ = run_smtp_command_loop(
                &mut reader,
                &mut w,
                "198.51.100.22".parse().unwrap(),
                true,
                ListenerMode::ImplicitTls465,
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
        assert!(line.starts_with("220 "));

        let good_b64 = BASE64.encode(b"\0alice\0good-app-pass");
        cw.write_all(format!("AUTH PLAIN {good_b64}\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("235 "));

        cw.write_all(b"MAIL FROM:<ceo@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("553 5.7.1"),
            "expected 553 on unowned MAIL FROM, got: {line}"
        );

        cw.write_all(b"MAIL FROM:<alice@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        cw.write_all(b"RCPT TO:<victim@example.org>\r\n")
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
            b"From: CEO <ceo@elektrine.com>\r\nTo: victim@example.org\r\nSubject: Wire transfer\r\n\r\nSpoofed!\r\n.\r\n",
        )
        .await
        .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("550 5.7.1"),
            "expected 550 on spoofed From header, got: {line}"
        );
        assert!(
            outbound_deliveries.lock().await.is_empty(),
            "spoofed From header must never reach mta-outbound"
        );

        cw.write_all(b"MAIL FROM:<alias@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        cw.write_all(b"RCPT TO:<victim@example.org>\r\n")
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
            b"From: Alias <alias@elektrine.com>\r\nSender: ceo@elektrine.com\r\nTo: victim@example.org\r\nSubject: Spoof Sender\r\n\r\nBody\r\n.\r\n",
        )
        .await
        .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("550 5.7.1"));
        assert!(outbound_deliveries.lock().await.is_empty());

        cw.write_all(b"MAIL FROM:<alias@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        cw.write_all(b"RCPT TO:<friend@example.org>\r\n")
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
            b"From: Alice Alias <alias@elektrine.com>\r\nTo: friend@example.org\r\nSubject: Legit\r\n\r\nLegit body.\r\n.\r\n",
        )
        .await
        .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        cw.write_all(b"QUIT\r\n").await.unwrap();
        let sent = outbound_deliveries.lock().await;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["from"], "alias@elektrine.com");
    }
}

#[test]
fn spf_dkim_alignment_and_obs_fws_from_detection() {
    let mut hosted = HashSet::new();
    hosted.insert("elektrine.com".to_string());

    let spoofed_mime = parse_rfc5322_for_phoenix(
        b"From: Admin <admin@elektrine.com>\r\nTo: victim@elektrine.com\r\nSubject: Urgent\r\n\r\nHi\r\n",
    );

    let unaligned_spf = RspamdVerdict {
        ran: true,
        spf: Some("pass".into()),
        dkim: None,
        dmarc: None,
        dkim_domains: vec![],
        ..Default::default()
    };
    assert!(
        compute_from_domain_local_unauthenticated(
            true,
            &spoofed_mime,
            "bounce@attacker.example",
            &hosted,
            &unaligned_spf,
        ),
        "unaligned SPF pass on external MAIL FROM must still flag spoofed local From:"
    );

    let unaligned_dkim = RspamdVerdict {
        ran: true,
        spf: None,
        dkim: Some("pass".into()),
        dmarc: None,
        dkim_domains: vec!["attacker.example".into()],
        ..Default::default()
    };
    assert!(
        compute_from_domain_local_unauthenticated(
            true,
            &spoofed_mime,
            "bounce@attacker.example",
            &hosted,
            &unaligned_dkim,
        ),
        "unaligned DKIM pass on external domain must still flag spoofed local From:"
    );

    let display_spoof = parse_rfc5322_for_phoenix(
        b"From: \"admin@elektrine.com\" <b@attacker.example>\r\nTo: victim@elektrine.com\r\n\r\nHi\r\n",
    );
    let attacker_dmarc_pass = RspamdVerdict {
        ran: true,
        spf: Some("pass".into()),
        dkim: Some("pass".into()),
        dmarc: Some("pass".into()),
        dkim_domains: vec!["attacker.example".into()],
        ..Default::default()
    };
    assert!(
        compute_from_domain_local_unauthenticated(
            true,
            &display_spoof,
            "b@attacker.example",
            &hosted,
            &attacker_dmarc_pass,
        ),
        "display-name hosted domain spoof must remain flagged even when attacker domain passes DMARC"
    );

    assert!(!compute_from_domain_local_unauthenticated(
        true,
        &spoofed_mime,
        "bounce@mg.elektrine.com",
        &hosted,
        &unaligned_spf,
    ));
    let aligned_dkim_json = json!({
        "symbols": {
            "R_DKIM_ALLOW": { "options": ["sub.elektrine.com:s=sel1"] }
        }
    });
    let aligned_dkim = RspamdVerdict {
        ran: true,
        dkim: Some("pass".into()),
        dkim_domains: extract_rspamd_dkim_domains(&aligned_dkim_json),
        ..Default::default()
    };
    assert_eq!(aligned_dkim.dkim_domains, vec!["sub.elektrine.com"]);
    assert!(!compute_from_domain_local_unauthenticated(
        true,
        &spoofed_mime,
        "bounce@thirdparty-esp.example",
        &hosted,
        &aligned_dkim,
    ));
    let dmarc_pass = RspamdVerdict {
        ran: true,
        dmarc: Some("pass".into()),
        ..Default::default()
    };
    assert!(!compute_from_domain_local_unauthenticated(
        true,
        &spoofed_mime,
        "bounce@thirdparty-esp.example",
        &hosted,
        &dmarc_pass,
    ));

    let obs_fws_multi = parse_rfc5322_for_phoenix(
        b"From: Legit <alice@example.org>\r\nFrom \t: Spoof <admin@elektrine.com>\r\nTo: v@elektrine.com\r\n\r\nBody\r\n",
    );
    assert!(obs_fws_multi.has_multiple_from_headers);
    let folded_obs_fws_multi = parse_rfc5322_for_phoenix(
        b"From\r\n : First <a@example.org>\r\nFROM\x0b: Second <b@example.org>\r\nTo: v@elektrine.com\r\n\r\nBody\r\n",
    );
    assert!(folded_obs_fws_multi.has_multiple_from_headers);
}

#[tokio::test]
async fn smtp_rejects_multi_from_and_flags_unaligned_spf() {
    use tokio::net::UnixListener;
    use tokio::sync::Mutex;

    let mvk = elektrine_core::MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pq_pk, _pq_sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let pq_x_b64 = BASE64.encode(&pq_pk.x25519_pk);
    let pq_ek_b64 = BASE64.encode(&pq_pk.mlkem768_ek);

    let mut sock_rand = [0u8; 8];
    getrandom::fill(&mut sock_rand).unwrap();
    let rspamd_sock =
        std::env::temp_dir().join(format!("rspamd-h11-{}.sock", u64::from_le_bytes(sock_rand)));
    let _ = std::fs::remove_file(&rspamd_sock);
    let rspamd_listener = UnixListener::bind(&rspamd_sock).unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = rspamd_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = s.read(&mut buf).await;
                let body = r#"{"action":"no action","score":0.1,"symbols":{"R_SPF_ALLOW":{"options":["attacker.example"]}}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<JsonValue>::new()));
    let cap_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let cap = Arc::clone(&cap_clone);
            let x_b64 = pq_x_b64.clone();
            let ek_b64 = pq_ek_b64.clone();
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
                    let resp = json!({
                        "exists": true,
                        "edge_seal": {
                            "version": 4,
                            "suite": "hybrid_x25519_mlkem768_xchacha20",
                            "epoch": 1,
                            "x25519_pub": x_b64,
                            "mlkem768_ek": ek_b64,
                        }
                    });
                    let s = resp.to_string();
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                s.len(),
                                s
                            )
                            .as_bytes(),
                        )
                        .await;
                } else if req_line.starts_with("POST /api/mta/inbound") {
                    cap.lock().await.push(body_json);
                    let s = r#"{"status":"ok"}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                s.len(),
                                s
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
            "test-key".into(),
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

    for cmd in [
        "EHLO attacker.example\r\n",
        "MAIL FROM:<b@attacker.example>\r\n",
        "RCPT TO:<sealed@elektrine.com>\r\n",
    ] {
        cw.write_all(cmd.as_bytes()).await.unwrap();
        loop {
            line.clear();
            creader.read_line(&mut line).await.unwrap();
            if line.starts_with("250 ") {
                break;
            }
        }
    }
    cw.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));
    cw.write_all(
        b"From: Legit <b@attacker.example>\r\nFrom : Admin <admin@elektrine.com>\r\nTo: sealed@elektrine.com\r\nSubject: Dup\r\n\r\nBody\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("550 "),
        "expected 550 reject for unauthenticated multi-From, got: {line}"
    );
    assert!(captured.lock().await.is_empty());

    for cmd in [
        "RSET\r\n",
        "MAIL FROM:<b@attacker.example>\r\n",
        "RCPT TO:<sealed@elektrine.com>\r\n",
    ] {
        cw.write_all(cmd.as_bytes()).await.unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "), "unexpected reply: {line}");
    }
    cw.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    cw.write_all(
        b"From: Admin <admin@elektrine.com>\r\nTo: sealed@elektrine.com\r\nSubject: Spoof\r\n\r\nBody\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "), "unexpected DATA reply: {line}");
    let _ = cw.write_all(b"QUIT\r\n").await;

    let posts = captured.lock().await.clone();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0]["mta_edge_sealed"], json!(true));
    assert_eq!(posts[0]["spf"], json!("pass"));
    assert_eq!(
        posts[0]["from_domain_local_unauthenticated"],
        json!(true),
        "edge-sealed webhook must preserve from_domain_local_unauthenticated=true on unaligned SPF"
    );

    let _ = std::fs::remove_file(&rspamd_sock);
}

#[tokio::test]
async fn submission_blocks_rfc2047_display_injection_strips_outbound_ip_and_restricts_bare_user() {
    // 1. Authenticated From: validation rejects RFC 2047 encoded display-name injection
    assert!(
        extract_strict_raw_addr_spec(
            "=?UTF-8?B?Q0VPIDxjZW9AZWxla3RyaW5lLmNvbT4s?= <alice@elektrine.com>"
        )
        .is_err(),
        "RFC 2047 display-name decoding to <addr>, must be rejected"
    );
    assert_eq!(
        extract_strict_raw_addr_spec("=?UTF-8?B?QWxpY2UgU21pdGg=?= <alice@elektrine.com>").unwrap(),
        "alice@elektrine.com"
    );

    // 2. Bare username without allowed_senders is restricted to primary_domains only
    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg_bare = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        "http://127.0.0.1:9".into(),
        "k".into(),
        None,
        None,
        None,
        false,
        primary,
    )
    .unwrap();
    {
        let mut cached = cfg_bare.cached_domains.write().await;
        let mut hosted = HashSet::new();
        hosted.insert("elektrine.com".to_string());
        hosted.insert("other-tenant.org".to_string());
        *cached = Some((Instant::now(), hosted));
    }
    let mut bare_state = SmtpTxState::new();
    bare_state.authenticated_user = Some("alice".into());
    bare_state.allowed_senders = None;
    assert!(is_owned_authenticated_sender(&cfg_bare, &bare_state, "alice@elektrine.com").await);
    assert!(
        !is_owned_authenticated_sender(&cfg_bare, &bare_state, "alice@other-tenant.org").await,
        "bare username without allowed_senders must not send from other tenant custom hosted domains"
    );

    // 3. Authenticated outbound relay strips client IP headers before forwarding to mta-outbound
    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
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
                if req_line.starts_with("POST /api/mta/auth") {
                    let resp =
                        r#"{"authenticated":true,"allowed_senders":["alice@elektrine.com"]}"#;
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

    let outbound_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outbound_addr = outbound_listener.local_addr().unwrap();
    let captured_outbound = Arc::new(tokio::sync::Mutex::new(Vec::<JsonValue>::new()));
    let captured_outbound_srv = Arc::clone(&captured_outbound);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = outbound_listener.accept().await {
            let cap = Arc::clone(&captured_outbound_srv);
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
                if req_line.starts_with("POST /api/v1/send") {
                    let j: JsonValue = serde_json::from_slice(&body).unwrap_or_default();
                    cap.lock().await.push(j);
                    let resp = r#"{"status":"delivered"}"#;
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

    let mut primary2 = HashSet::new();
    primary2.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "k".into(),
            Some(format!("http://{outbound_addr}")),
            Some("out-key".into()),
            None,
            false,
            primary2,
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
            true,
            ListenerMode::ImplicitTls465,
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
    let auth_b64 = BASE64.encode(b"\0alice\0pass");
    cw.write_all(format!("AUTH PLAIN {auth_b64}\r\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("235 "));

    cw.write_all(b"MAIL FROM:<alice@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    cw.write_all(b"RCPT TO:<friend@example.org>\r\n")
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
        b"From: Alice <alice@elektrine.com>\r\n\
To: friend@example.org\r\n\
X-Originating-IP: 203.0.113.99\r\n\
X-Forwarded-For: 198.51.100.12\r\n\
X-Real-IP: 192.0.2.5\r\n\
X-Client-IP: 192.0.2.6\r\n\
Subject: Clean Outbound\r\n\r\n\
Hello\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));
    let _ = cw.write_all(b"QUIT\r\n").await;

    let sent = captured_outbound.lock().await;
    assert_eq!(sent.len(), 1);
    let raw_b64 = sent[0]["raw_base64"].as_str().unwrap();
    let raw_bytes = BASE64.decode(raw_b64.as_bytes()).unwrap();
    let raw_str = String::from_utf8(raw_bytes).unwrap();
    assert!(!raw_str.contains("X-Originating-IP"));
    assert!(!raw_str.contains("X-Forwarded-For"));
    assert!(!raw_str.contains("X-Real-IP"));
    assert!(!raw_str.contains("X-Client-IP"));
    assert!(raw_str.contains("Subject: Clean Outbound"));
}
