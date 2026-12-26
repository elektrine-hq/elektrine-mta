use super::*;

#[test]
fn fail_closed_http_2xx_auth_and_recipient_parsing() {
    for bad_body in [
        b"".as_slice(),
        b"<html>200 OK proxy page</html>".as_slice(),
        b"{}".as_slice(),
        b"{\"ok\":true}".as_slice(),
        b"{\"authenticated\":\"true\"}".as_slice(),
        b"{\"authenticated\":1}".as_slice(),
        b"{\"authenticated\":null}".as_slice(),
    ] {
        assert!(
            parse_smtp_auth_response(200, bad_body).is_err(),
            "auth 200 with malformed/ambiguous body {:?} must fail closed",
            String::from_utf8_lossy(bad_body)
        );
    }

    let denied = parse_smtp_auth_response(200, br#"{"authenticated":false}"#).unwrap();
    assert!(!denied.authenticated);
    assert!(denied.allowed_senders.is_none());

    let allowed = parse_smtp_auth_response(
        200,
        br#"{"authenticated":true,"allowed_senders":["Alice@Elektrine.com"," "]}"#,
    )
    .unwrap();
    assert!(allowed.authenticated);
    assert_eq!(
        allowed.allowed_senders,
        Some(["alice@elektrine.com".to_string()].into_iter().collect())
    );

    assert!(!parse_smtp_auth_response(401, b"").unwrap().authenticated);
    assert!(!parse_smtp_auth_response(403, b"").unwrap().authenticated);
    assert!(parse_smtp_auth_response(500, b"{}").is_err());

    for bad_body in [
        b"".as_slice(),
        b"<html>proxy page</html>".as_slice(),
        b"{}".as_slice(),
        b"{\"exists\":\"true\"}".as_slice(),
        b"{\"exists\":1}".as_slice(),
        b"{\"exists\":null}".as_slice(),
    ] {
        assert!(
            parse_verify_recipient_response(200, bad_body).is_err(),
            "verify-recipient 200 with malformed/ambiguous body {:?} must fail closed",
            String::from_utf8_lossy(bad_body)
        );
    }

    let missing = parse_verify_recipient_response(200, br#"{"exists":false}"#).unwrap();
    assert!(!missing.exists);
    assert!(missing.edge_seal.is_none());

    let present = parse_verify_recipient_response(200, br#"{"exists":true}"#).unwrap();
    assert!(present.exists);
    assert!(present.edge_seal.is_none());
    assert!(present.delivery_token.is_none());
    assert_eq!(present.timestamp_bucket_secs, 0);

    let blinded = parse_verify_recipient_response(
        200,
        br#"{"exists":true,"delivery_token":"tok123","timestamp_bucket_secs":900}"#,
    )
    .unwrap();
    assert!(blinded.exists);
    assert_eq!(blinded.delivery_token.as_deref(), Some("tok123"));
    assert_eq!(blinded.timestamp_bucket_secs, 900);

    let not_found = parse_verify_recipient_response(404, b"").unwrap();
    assert!(!not_found.exists);
    assert!(parse_verify_recipient_response(502, b"bad gateway").is_err());
}

async fn run_duplex_http_response(
    raw_resp: Vec<u8>,
) -> Result<(u16, Zeroizing<Vec<u8>>), AirlockError> {
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let mut drain = [0u8; 1024];
        let _ = server.read(&mut drain).await;
        let _ = server.write_all(&raw_resp).await;
        let _ = server.shutdown().await;
    });
    let res = write_and_read_http_response(
        &mut client,
        b"GET /test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        b"",
    )
    .await;
    let _ = server_task.await;
    res.map(|(status, body, _)| (status, body))
}

#[tokio::test]
async fn http_response_chunked_valid_extensions_and_trailers() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
        5;ext=1\r\nhello\r\n\
        6;foo=\"bar\"\r\n world\r\n\
        0;last=yes\r\nX-Trailer: 1\r\n\r\n"
        .to_vec();
    let (status, body) = run_duplex_http_response(raw)
        .await
        .expect("valid chunked response must succeed");
    assert_eq!(status, 200);
    assert_eq!(&*body, b"hello world");
}

#[tokio::test]
async fn http_response_chunked_rejects_invalid_hex_and_sign() {
    for bad_size in ["ZZ", "+5", "-1", "", " 5"] {
        let raw = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{bad_size}\r\nhello\r\n0\r\n\r\n"
        )
        .into_bytes();
        let err = run_duplex_http_response(raw)
            .await
            .expect_err("invalid chunk size must fail");
        assert!(
            matches!(err, AirlockError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData),
            "expected InvalidData for chunk size {bad_size:?}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn http_response_chunked_rejects_eof_and_bad_crlf() {
    let eof_before_zero =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n".to_vec();
    let err = run_duplex_http_response(eof_before_zero)
        .await
        .expect_err("EOF before 0 chunk must fail");
    assert!(
        matches!(err, AirlockError::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof),
        "expected UnexpectedEof, got {err:?}"
    );

    let eof_in_trailer =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n".to_vec();
    let err = run_duplex_http_response(eof_in_trailer)
        .await
        .expect_err("EOF before trailer end must fail");
    assert!(
        matches!(err, AirlockError::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof),
        "expected UnexpectedEof, got {err:?}"
    );

    let bad_crlf =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n".to_vec();
    let err = run_duplex_http_response(bad_crlf)
        .await
        .expect_err("corrupt chunk CRLF must fail");
    assert!(
        matches!(err, AirlockError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData),
        "expected InvalidData, got {err:?}"
    );

    let missing_crlf = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello".to_vec();
    let err = run_duplex_http_response(missing_crlf)
        .await
        .expect_err("EOF where chunk CRLF expected must fail");
    assert!(
        matches!(err, AirlockError::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof),
        "expected UnexpectedEof, got {err:?}"
    );
}

#[tokio::test]
async fn http_response_rejects_oversized_and_bad_len() {
    let over_hex = format!("{:x}", MAX_HTTP_RESP_BODY + 1);
    let oversized_chunked =
        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{over_hex}\r\n").into_bytes();
    let err = run_duplex_http_response(oversized_chunked)
        .await
        .expect_err("oversized chunk must fail");
    assert!(matches!(err, AirlockError::MessageTooLarge552));

    let bad_cl = b"HTTP/1.1 200 OK\r\nContent-Length: +12\r\n\r\nhello world!".to_vec();
    let err = run_duplex_http_response(bad_cl)
        .await
        .expect_err("malformed Content-Length must fail");
    assert!(matches!(err, AirlockError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData));

    let conflict_cl =
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!".to_vec();
    let err = run_duplex_http_response(conflict_cl)
        .await
        .expect_err("conflicting Content-Length must fail");
    assert!(matches!(err, AirlockError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData));

    let mut exact_4mib = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    exact_4mib.resize(exact_4mib.len() + MAX_HTTP_RESP_BODY, b'A');
    let (status, body) = run_duplex_http_response(exact_4mib)
        .await
        .expect("exact 4 MiB unframed response must succeed");
    assert_eq!(status, 200);
    assert_eq!(body.len(), MAX_HTTP_RESP_BODY);

    let mut over_4mib = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    over_4mib.resize(over_4mib.len() + MAX_HTTP_RESP_BODY + 1, b'B');
    let err = run_duplex_http_response(over_4mib)
        .await
        .expect_err("4 MiB + 1 unframed response must fail with MessageTooLarge552");
    assert!(matches!(err, AirlockError::MessageTooLarge552));
}

#[tokio::test]
async fn http_response_rejects_conflicting_te_and_cl() {
    let te_then_cl = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nF\r\n{\"exists\":true}\r\n0\r\n\r\n".to_vec();
    let err1 = run_duplex_http_response(te_then_cl)
        .await
        .expect_err("TE chunked + Content-Length must be rejected");
    assert!(
        matches!(err1, AirlockError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData),
        "expected InvalidData, got {err1:?}"
    );

    let cl_then_te = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: gzip, chunked\r\n\r\nF\r\n{\"exists\":true}\r\n0\r\n\r\n".to_vec();
    let err2 = run_duplex_http_response(cl_then_te)
        .await
        .expect_err("Content-Length + TE chunked must be rejected");
    assert!(
        matches!(err2, AirlockError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData),
        "expected InvalidData, got {err2:?}"
    );
}

#[tokio::test]
async fn http_response_bounds_unterminated_chunk_and_hdr() {
    let oversized_no_nl = vec![b'A'; MAX_HTTP_HEADER_LINE + 65_536];

    let err_status = run_duplex_http_response(oversized_no_nl.clone())
        .await
        .expect_err("unterminated >64 KiB status line must fail");
    assert!(matches!(err_status, AirlockError::MessageTooLarge552));

    let mut bad_hdr = b"HTTP/1.1 200 OK\r\nX-Huge: ".to_vec();
    bad_hdr.extend_from_slice(&oversized_no_nl);
    let err_hdr = run_duplex_http_response(bad_hdr)
        .await
        .expect_err("unterminated >64 KiB header line must fail");
    assert!(matches!(err_hdr, AirlockError::MessageTooLarge552));

    let mut bad_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=".to_vec();
    bad_chunk.extend_from_slice(&oversized_no_nl);
    let err_chunk = run_duplex_http_response(bad_chunk)
        .await
        .expect_err("unterminated >64 KiB chunk line must fail");
    assert!(matches!(err_chunk, AirlockError::MessageTooLarge552));

    let mut bad_trailer =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: ".to_vec();
    bad_trailer.extend_from_slice(&oversized_no_nl);
    let err_trailer = run_duplex_http_response(bad_trailer)
        .await
        .expect_err("unterminated >64 KiB trailer line must fail");
    assert!(matches!(err_trailer, AirlockError::MessageTooLarge552));
}

#[tokio::test]
async fn http_json_reuses_keepalive_and_recovers_stale_eof() {
    use std::sync::atomic::AtomicUsize;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let srv_handle = tokio::spawn(async move {
        let (mut sock1, _) = listener.accept().await.unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        for req_num in 1..=2 {
            let mut buf = [0u8; 2048];
            let mut filled = 0usize;
            loop {
                let n = sock1.read(&mut buf[filled..]).await.unwrap();
                assert!(n > 0);
                filled += n;
                if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let body = format!("{{\"ok\":true,\"n\":{req_num}}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            sock1.write_all(resp.as_bytes()).await.unwrap();
            sock1.flush().await.unwrap();
        }
        drop(sock1);

        let (mut sock2, _) = listener.accept().await.unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let mut buf = [0u8; 2048];
        let mut filled = 0usize;
        loop {
            let n = sock2.read(&mut buf[filled..]).await.unwrap();
            assert!(n > 0);
            filled += n;
            if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let body = r#"{"ok":true,"n":3}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock2.write_all(resp.as_bytes()).await.unwrap();
        sock2.flush().await.unwrap();
    });

    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let cfg = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        base_url.clone(),
        "test-key".into(),
        None,
        None,
        false,
        HashSet::new(),
    )
    .unwrap();
    let connector = cfg.https_connector;

    let (s1, b1) = http_json_request(
        &connector,
        &base_url,
        "GET",
        "/health",
        "test-key",
        None,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(s1, 200);
    assert_eq!(&*b1, br#"{"ok":true,"n":1}"#);

    let (s2, b2) = http_json_request(
        &connector,
        &base_url,
        "GET",
        "/health",
        "test-key",
        None,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(s2, 200);
    assert_eq!(&*b2, br#"{"ok":true,"n":2}"#);
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "two sequential requests must reuse a single pooled TCP connection"
    );

    tokio::time::sleep(Duration::from_millis(30)).await;
    let (s3, b3) = http_json_request(
        &connector,
        &base_url,
        "GET",
        "/health",
        "test-key",
        None,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(s3, 200);
    assert_eq!(&*b3, br#"{"ok":true,"n":3}"#);
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "stale keep-alive EOF must transparently retry on fresh connection"
    );

    srv_handle.await.unwrap();
}

#[tokio::test]
async fn http_json_signs_webhook_hmac_headers_and_does_not_retry_post() {
    use std::sync::atomic::AtomicUsize;

    let api_key = "super-secret-webhook-key";
    let body_bytes = br#"{"email":"alice@elektrine.com"}"#;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_headers = Arc::new(tokio::sync::Mutex::new(HashMap::<String, String>::new()));
    let seen_headers_srv = Arc::clone(&seen_headers);
    let post_accepts = Arc::new(AtomicUsize::new(0));
    let post_accepts_srv = Arc::clone(&post_accepts);

    let srv = tokio::spawn(async move {
        // 1st connection: capture headers and return 200 OK
        let (mut sock1, _) = listener.accept().await.unwrap();
        let (r1, mut w1) = sock1.split();
        let mut br1 = BufReader::new(r1);
        let mut req_line = String::new();
        br1.read_line(&mut req_line).await.unwrap();
        let mut clen = 0usize;
        let mut hdrs = HashMap::new();
        loop {
            let mut l = String::new();
            let n = br1.read_line(&mut l).await.unwrap();
            if n == 0 || l == "\r\n" || l == "\n" {
                break;
            }
            if let Some((k, v)) = l.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                if kl == "content-length" {
                    clen = v.trim().parse().unwrap_or(0);
                }
                hdrs.insert(kl, v.trim().to_string());
            }
        }
        let mut body = vec![0u8; clen];
        br1.read_exact(&mut body).await.unwrap();
        *seen_headers_srv.lock().await = hdrs;
        let resp =
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
        w1.write_all(resp).await.unwrap();

        // 2nd connection: abruptly close after reading POST to verify POST is never retried
        if let Ok((mut sock2, _)) = listener.accept().await {
            post_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut drain = [0u8; 1024];
            let _ = sock2.read(&mut drain).await;
            drop(sock2);
        }
    });

    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let cfg = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        base_url.clone(),
        api_key.into(),
        None,
        None,
        false,
        HashSet::new(),
    )
    .unwrap();

    let (status, _) = http_json_request(
        &cfg.https_connector,
        &base_url,
        "POST",
        "/api/mta/inbound?v=1",
        api_key,
        Some(body_bytes),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);

    let hdrs = seen_headers.lock().await.clone();
    let ts = hdrs
        .get("x-elektrine-timestamp")
        .expect("X-Elektrine-Timestamp must be sent");
    let nonce = hdrs
        .get("x-elektrine-nonce")
        .expect("X-Elektrine-Nonce must be sent");
    let sig = hdrs
        .get("x-elektrine-signature")
        .expect("X-Elektrine-Signature must be sent");
    assert_eq!(nonce.len(), 32);
    assert!(
        nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(sig.len(), 64);

    let prefix = format!("POST\n/api/mta/inbound?v=1\n{ts}\n{nonce}\n");
    let expected_sig = HEXLOWER.encode(&hmac_sha256_slices(
        api_key.as_bytes(),
        &[prefix.as_bytes(), body_bytes],
    ));
    assert_eq!(sig, &expected_sig);

    let err = http_json_request(
        &cfg.https_connector,
        &base_url,
        "POST",
        "/api/mta/inbound",
        api_key,
        Some(body_bytes),
        Duration::from_secs(2),
    )
    .await
    .expect_err("POST hitting EOF must fail instead of retrying");
    assert!(matches!(err, AirlockError::Io(_)));
    assert_eq!(post_accepts.load(Ordering::SeqCst), 1);

    srv.await.unwrap();
}

#[tokio::test]
async fn relay_authenticated_outbound_signs_hmac_with_sha256_hex_body() {
    let outbound_key = "outbound-relay-hmac-key";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(tokio::sync::Mutex::new(
        Option::<(String, HashMap<String, String>, Vec<u8>)>::None,
    ));
    let captured_srv = Arc::clone(&captured);

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (r, mut w) = sock.split();
        let mut br = BufReader::new(r);
        let mut req_line = String::new();
        br.read_line(&mut req_line).await.unwrap();
        let mut clen = 0usize;
        let mut hdrs = HashMap::new();
        loop {
            let mut l = String::new();
            let n = br.read_line(&mut l).await.unwrap();
            if n == 0 || l == "\r\n" || l == "\n" {
                break;
            }
            if let Some((k, v)) = l.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                if kl == "content-length" {
                    clen = v.trim().parse().unwrap_or(0);
                }
                hdrs.insert(kl, v.trim().to_string());
            }
        }
        let mut body = vec![0u8; clen];
        br.read_exact(&mut body).await.unwrap();
        *captured_srv.lock().await = Some((req_line, hdrs, body));
        w.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"success\":true}",
        )
        .await
        .unwrap();
    });

    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let cfg = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        "http://127.0.0.1:1".into(),
        "phoenix-key".into(),
        Some(base_url),
        Some(outbound_key.into()),
        false,
        HashSet::new(),
    )
    .unwrap();

    cfg.relay_authenticated_outbound(
        "alice@elektrine.com",
        &["bob@external.example".into()],
        b"From: alice@elektrine.com\r\nTo: bob@external.example\r\nSubject: Hi\r\n\r\nHello\r\n",
    )
    .await
    .expect("outbound relay should succeed");
    srv.await.unwrap();

    let (req_line, hdrs, body) = captured.lock().await.clone().expect("request captured");
    assert!(req_line.starts_with("POST /api/v1/send HTTP/1.1"));
    let ts = hdrs.get("x-elektrine-timestamp").unwrap();
    let nonce = hdrs.get("x-elektrine-nonce").unwrap();
    let sig = hdrs.get("x-elektrine-signature").unwrap();

    let body_hash_hex = HEXLOWER.encode(&sha256_bytes(&body));
    let canonical = format!("POST\n/api/v1/send\n{ts}\n{nonce}\n{body_hash_hex}");
    let expected = HEXLOWER.encode(&hmac_sha256_slices(
        outbound_key.as_bytes(),
        &[canonical.as_bytes()],
    ));
    assert_eq!(sig, &expected);
}

#[test]
fn interleave_socket_addrs_prefers_ipv4_first_and_alternates_families() {
    use std::net::SocketAddr;
    let v6_a: SocketAddr = "[2a0e:97c0:180:16::1]:443".parse().unwrap();
    let v6_b: SocketAddr = "[2604:2dc0:202:300::3f50]:443".parse().unwrap();
    let v4_a: SocketAddr = "40.160.159.164:443".parse().unwrap();
    let v4_b: SocketAddr = "89.34.230.185:443".parse().unwrap();

    let ordered = interleave_socket_addrs(vec![v6_a, v6_b, v4_a, v4_b, v4_a]);
    assert_eq!(ordered, vec![v4_a, v6_a, v4_b, v6_b]);
}
