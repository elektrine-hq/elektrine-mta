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
