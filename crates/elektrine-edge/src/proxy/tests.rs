use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::RwLock;

use elektrine_core::ohttp::{
    decapsulate_response, decode_bhttp_response, encapsulate_request_deterministic,
    encode_bhttp_request, BhttpRequest,
};
use sha2::{Digest, Sha256};

use crate::atomine::has_leading_zero_bits;
use crate::config_sync::OriginTable;
use crate::rules::RuleMatch;

fn solve_test_pow(challenge: &str, diff: u8) -> String {
    for n in 0u64.. {
        let candidate = n.to_string();
        let digest: [u8; 32] = Sha256::digest(format!("{challenge}:{candidate}").as_bytes()).into();
        if has_leading_zero_bits(&digest, diff) {
            return candidate;
        }
    }
    unreachable!()
}

async fn read_raw_http_response<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    raw
}

fn public_origin(host: &str, port: u16) -> OriginEntry {
    OriginEntry {
        host: host.to_string(),
        origin_type: "public".to_string(),
        origin_scheme: Some("http".to_string()),
        origin_host: Some("127.0.0.1".to_string()),
        origin_port: Some(port),
        origin_host_header: Some(host.to_string()),
        atomine_gate: false,
        mode: "confidential_l7".to_string(),
        strip_client_ip: true,
        origin_tls_verify: true,
        send_edge_source_token: false,
        ..OriginEntry::default()
    }
}

#[test]
fn strip_client_ip_headers_removes_forwarding_headers() {
    let headers = vec![
        ("Accept".to_string(), "application/json".to_string()),
        ("X-Forwarded-For".to_string(), "203.0.113.9".to_string()),
        ("X-Real-IP".to_string(), "203.0.113.9".to_string()),
        ("Forwarded".to_string(), "for=203.0.113.9".to_string()),
        ("CF-Connecting-IP".to_string(), "203.0.113.9".to_string()),
        ("True-Client-IP".to_string(), "203.0.113.9".to_string()),
    ];
    let stripped = strip_client_ip_headers(&headers);
    assert_eq!(
        stripped,
        vec![("Accept".to_string(), "application/json".to_string())]
    );
}

#[tokio::test]
async fn live_loopback_ohttp_gateway_forwards_without_ip_headers() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let (head, leftover) =
            read_http_head(&mut sock, 65536, Duration::from_secs(5))
                .await
                .unwrap();
        let _ = read_bounded_body(&mut sock, &head.headers, leftover, 65536)
            .await
            .unwrap();
        assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")));
        let _ = write_http_response(&mut sock, 200, "application/json", br#"{"secret":"ok"}"#).await;
    });

    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-loopback", 3, None));
    let mut table_inner = OriginTable::default();
    table_inner.insert_for_test(OriginEntry {
        host: "elektrine.com".to_string(),
        origin_type: "platform".to_string(),
        origin_scheme: None,
        origin_host: None,
        origin_port: None,
        origin_host_header: Some("elektrine.com".to_string()),
        atomine_gate: false,
        mode: "confidential_l7".to_string(),
        strip_client_ip: true,
        origin_tls_verify: true,
        send_edge_source_token: false,
        ..OriginEntry::default()
    });
    let table = Arc::new(RwLock::new(table_inner));
    let metrics = Arc::new(EdgeMetrics::default());

    let state = EdgeProxyState::new(
        identity.clone(),
        table,
        metrics.clone(),
        Some(format!("http://127.0.0.1:{}", origin_addr.port())),
    )
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let bhttp_req = encode_bhttp_request(&BhttpRequest {
        method: "GET".to_string(),
        scheme: "https".to_string(),
        authority: "elektrine.com".to_string(),
        path: "/api/kt/head".to_string(),
        headers: vec![("x-forwarded-for".to_string(), "198.51.100.5".to_string())],
        body: Vec::new(),
    })
    .unwrap();
    let eph_sk = [0x44u8; 32];
    let (enc_req, client_ctx) =
        encapsulate_request_deterministic(&identity.ohttp_key_config, &eph_sk, &bhttp_req)
            .unwrap();

    let mut client = TcpStream::connect(edge_addr).await.unwrap();
    let http_req = format!(
        "POST /ohttp HTTP/1.1\r\nHost: edge\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        enc_req.len()
    );
    client.write_all(http_req.as_bytes()).await.unwrap();
    client.write_all(&enc_req).await.unwrap();
    let raw_resp = read_raw_http_response(&mut client).await;

    let resp = parse_http_response(&raw_resp).unwrap();
    assert_eq!(resp.status, 200);
    let dec_bhttp = decapsulate_response(&client_ctx, &resp.body).unwrap();
    let inner = decode_bhttp_response(&dec_bhttp).unwrap();
    assert_eq!(inner.status, 200);
    assert_eq!(inner.body, br#"{"secret":"ok"}"#);
    assert_eq!(metrics.requests_total.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn streams_customer_website_headers_cookies_and_chunked_body() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let (head, _) =
            read_http_head(&mut sock, 65536, Duration::from_secs(5))
                .await
                .unwrap();
        assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")));
        assert!(head.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("x-elektrine-edge-proxy") && v == "1"));

        let payload = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "Set-Cookie: sid=abc; HttpOnly\r\n",
            "Set-Cookie: theme=dark; Path=/\r\n",
            "Location: /welcome\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n",
            "\r\n",
            "7\r\n<h1>hi!\r\n",
            "5\r\n</h1>\r\n",
            "0\r\n\r\n"
        );
        sock.write_all(payload.as_bytes()).await.unwrap();
    });

    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-web", 1, None));
    let mut table = OriginTable::default();
    table.insert_for_test(public_origin("site.example", origin_addr.port()));
    let state = EdgeProxyState::new(
        identity,
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let mut client = TcpStream::connect(edge_addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: site.example\r\nX-Forwarded-For: 203.0.113.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let raw = read_raw_http_response(&mut client).await;
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("Content-Type: text/html; charset=utf-8\r\n"));
    assert!(text.contains("Set-Cookie: sid=abc; HttpOnly\r\n"));
    assert!(text.contains("Set-Cookie: theme=dark; Path=/\r\n"));
    assert!(text.contains("Location: /welcome\r\n"));

    let decoded = decode_chunked_body(&raw[raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..]).unwrap();
    assert_eq!(decoded, b"<h1>hi!</h1>");
}

#[tokio::test]
async fn blocks_ssrf_loops_and_gates_tls_allowlist() {
    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-sec", 1, None));
    let mut table = OriginTable::default();
    table.insert_for_test(public_origin("ssrf.example", 8080));
    let mut blind = public_origin("blind.example", 443);
    blind.mode = "blind_l4".to_string();
    table.insert_for_test(blind);

    let state = EdgeProxyState::new(
        identity,
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_extra_tls_domains(vec!["custom.example".to_string()]);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(b"GET / HTTP/1.1\r\nHost: ssrf.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r1 = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
    assert!(r1.starts_with("HTTP/1.1 502 "));

    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    c2.write_all(b"GET / HTTP/1.1\r\nHost: ssrf.example\r\nX-Elektrine-Edge-Proxy: 1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r2 = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
    assert!(r2.starts_with("HTTP/1.1 508 "));

    for (domain, expected) in [
        ("ssrf.example", "200"),
        ("custom.example", "200"),
        ("blind.example", "403"),
        ("nope.example", "403"),
    ] {
        let mut c = TcpStream::connect(edge_addr).await.unwrap();
        let req = format!("GET /_edge/tls/allow?domain={domain} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        c.write_all(req.as_bytes()).await.unwrap();
        let r = String::from_utf8_lossy(&read_raw_http_response(&mut c).await).into_owned();
        assert!(r.starts_with(&format!("HTTP/1.1 {expected} ")), "domain={domain} resp={r}");
    }
}

#[tokio::test]
async fn atomine_edge_gate_challenges_and_clears_after_pow() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5))
            .await
            .unwrap();
        let _ = write_http_response(&mut sock, 200, "text/plain", b"ORIGIN_CLEARED").await;
    });

    let mut gated = public_origin("protected.example", origin_addr.port());
    gated.atomine_gate = true;
    let mut table = OriginTable::default();
    table.insert_for_test(gated);

    let gate = Arc::new(AtomineEdgeGate::from_seed_for_test([0x77u8; 32], 4));
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-pow", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(true, gate);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(b"GET /app HTTP/1.1\r\nHost: protected.example\r\nUser-Agent: TestUA\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let html = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
    let marker = "name=\"challenge\" value=\"";
    let start = html.find(marker).expect("challenge input missing") + marker.len();
    let end = html[start..].find('"').unwrap() + start;
    let challenge = &html[start..end];
    let solution = solve_test_pow(challenge, 4);

    let body = format!("challenge={challenge}&solution={solution}&return_to=%2Fapp");
    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    let post = format!(
        "POST /__atomine_edge/verify HTTP/1.1\r\nHost: protected.example\r\nUser-Agent: TestUA\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    c2.write_all(post.as_bytes()).await.unwrap();
    let verify_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
    assert!(verify_resp.starts_with("HTTP/1.1 303 "));
    let cookie_prefix = format!("Set-Cookie: {ATOMINE_COOKIE_NAME}=");
    let cstart = verify_resp.find(&cookie_prefix).unwrap() + "Set-Cookie: ".len();
    let cend = verify_resp[cstart..].find(';').unwrap() + cstart;
    let cookie_kv = &verify_resp[cstart..cend];

    let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
    let get2 = format!(
        "GET /app HTTP/1.1\r\nHost: protected.example\r\nUser-Agent: TestUA\r\nCookie: {cookie_kv}\r\nConnection: close\r\n\r\n"
    );
    c3.write_all(get2.as_bytes()).await.unwrap();
    let final_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c3).await).into_owned();
    assert!(final_resp.ends_with("ORIGIN_CLEARED"));
}

#[tokio::test]
async fn enforces_edge_rules_and_ram_get_cache_hit_miss() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_cloned = origin_hits.clone();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin_listener.accept().await {
            hits_cloned.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_head(&mut sock, 4096, Duration::from_secs(5))
                .await
                .unwrap();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\nContent-Length: 9\r\nConnection: close\r\n\r\nCACHEABLE";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let mut table = OriginTable::default();
    table.insert_for_test(public_origin("app.rules.example", origin_addr.port()));
    table.insert_rule_for_test(EdgeRuleEntry {
        id: 1,
        zone_id: 1,
        zone_domain: "rules.example".to_string(),
        name: "old-redir".to_string(),
        priority: 10,
        match_cfg: RuleMatch {
            path_prefix: Some("/old".to_string()),
            ..Default::default()
        },
        action: serde_json::json!({"type": "redirect", "status": 301, "location": "/new"}),
    });
    table.insert_rule_for_test(EdgeRuleEntry {
        id: 2,
        zone_id: 1,
        zone_domain: "rules.example".to_string(),
        name: "rewrite".to_string(),
        priority: 20,
        match_cfg: RuleMatch::default(),
        action: serde_json::json!({"type": "rewrite_headers", "response": {"x-edge-rule": "applied"}}),
    });
    table.insert_rule_for_test(EdgeRuleEntry {
        id: 3,
        zone_id: 1,
        zone_domain: "rules.example".to_string(),
        name: "cache-get".to_string(),
        priority: 30,
        match_cfg: RuleMatch::default(),
        action: serde_json::json!({"type": "cache", "ttl_seconds": 120}),
    });

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-rules", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_cache(true, 4 * 1024 * 1024);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1. Redirect rule short-circuits before origin
    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(b"GET /old HTTP/1.1\r\nHost: app.rules.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r1 = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
    assert!(r1.starts_with("HTTP/1.1 301 "));
    assert!(r1.contains("Location: /new\r\n"));
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 2. First GET populates cache (MISS + rewritten header)
    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    c2.write_all(b"GET /page HTTP/1.1\r\nHost: app.rules.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r2 = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
    assert!(r2.contains("X-Elektrine-Cache: MISS\r\n"));
    assert!(r2.contains("x-edge-rule: applied\r\n"));
    assert!(r2.ends_with("CACHEABLE"));
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 3. Second GET hits cache without touching origin
    let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
    c3.write_all(b"GET /page HTTP/1.1\r\nHost: app.rules.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r3 = String::from_utf8_lossy(&read_raw_http_response(&mut c3).await).into_owned();
    assert!(r3.contains("X-Elektrine-Cache: HIT\r\n"));
    assert!(r3.contains("x-edge-rule: applied\r\n"));
    assert!(r3.ends_with("CACHEABLE"));
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn semaphore_rejects_excess_connections_with_503() {
    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-cap", 1, None)),
        Arc::new(RwLock::new(OriginTable::default())),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_limits(1, Duration::from_secs(5));

    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // Hold the single slot open with a silent connection that has not sent CRLFCRLF yet.
    let _holder = TcpStream::connect(edge_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Second concurrent connection immediately hits 503 Service Unavailable.
    let mut overflow = TcpStream::connect(edge_addr).await.unwrap();
    let resp = String::from_utf8_lossy(&read_raw_http_response(&mut overflow).await).into_owned();
    assert!(resp.starts_with("HTTP/1.1 503 "));
}

#[tokio::test]
async fn upgrades_websocket_and_forwards_tunnel_without_loop_header() {
    let ws_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = ws_origin.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = ws_origin.accept().await.unwrap();
        let _ = read_http_head(&mut sock, 4096, Duration::from_secs(5))
            .await
            .unwrap();
        sock.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 64];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
    });

    let cp_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_port = cp_origin.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = cp_origin.accept().await.unwrap();
        let (head, _) = read_http_head(&mut sock, 4096, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-elektrine-edge-proxy")));
        assert!(head.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("host") && v == "home.example"));
        let _ = write_http_response(&mut sock, 200, "text/plain", b"TUNNEL_OK").await;
    });

    let mut table = OriginTable::default();
    table.insert_for_test(public_origin("ws.example", ws_port));
    table.insert_for_test(OriginEntry {
        host: "home.example".to_string(),
        origin_type: "tunnel".to_string(),
        origin_scheme: None,
        origin_host: None,
        origin_port: None,
        origin_host_header: Some("home.example".to_string()),
        atomine_gate: false,
        mode: "confidential_l7".to_string(),
        strip_client_ip: true,
        origin_tls_verify: true,
        send_edge_source_token: false,
        ..OriginEntry::default()
    });

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-ws", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{cp_port}")),
    )
    .with_allow_private_origins_for_test(true);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let mut ws_client = TcpStream::connect(edge_addr).await.unwrap();
    ws_client
        .write_all(
            b"GET /chat HTTP/1.1\r\nHost: ws.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut ws_buf = vec![0u8; 256];
    let n = ws_client.read(&mut ws_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&ws_buf[..n]).starts_with("HTTP/1.1 101 "));
    ws_client.write_all(b"ping-ws").await.unwrap();
    let n2 = ws_client.read(&mut ws_buf).await.unwrap();
    assert_eq!(&ws_buf[..n2], b"ping-ws");

    let mut tun_client = TcpStream::connect(edge_addr).await.unwrap();
    tun_client
        .write_all(b"GET / HTTP/1.1\r\nHost: home.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let tun_resp = String::from_utf8_lossy(&read_raw_http_response(&mut tun_client).await).into_owned();
    assert!(tun_resp.ends_with("TUNNEL_OK"));
}

#[tokio::test]
async fn emits_signed_edge_source_only_for_platform_origins_and_strips_spoofed() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for _ in 0..3 {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let (head, _) = read_http_head(&mut sock, 65536, Duration::from_secs(5))
                .await
                .unwrap();
            let src = first_header(&head.headers, EDGE_SOURCE_HEADER).unwrap_or("");
            let auth = first_header(&head.headers, EDGE_SOURCE_AUTH_HEADER).unwrap_or("");
            let xff = first_header(&head.headers, "x-forwarded-for").unwrap_or("");
            let body = format!("src={src}|auth={auth}|xff={xff}");
            let _ = write_http_response(&mut sock, 200, "text/plain", body.as_bytes()).await;
        }
    });

    let mut platform = public_origin("elektrine.test", origin_port);
    platform.origin_type = "platform".to_string();
    platform.send_edge_source_token = true;
    let customer = public_origin("customer.test", origin_port);

    let mut table = OriginTable::default();
    table.insert_for_test(platform);
    table.insert_for_test(customer);

    let hasher = Arc::new(EdgeSourceHasher::from_seed_for_test(
        [0x44u8; 32],
        Some("edge-hmac-secret".to_string()),
    ));
    let conn_sources = Arc::new(ConnSourceMap::default());
    let expected_tok = hasher.hash_ip(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 42)));
    let expected_auth = hasher.sign_source_token(&expected_tok).unwrap();
    let _guard = conn_sources.register(54321, expected_tok.clone());

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-src", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{origin_port}")),
    )
    .with_allow_private_origins_for_test(true)
    .with_source_tracking(hasher, conn_sources);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // Platform origin gets verified token from ConnSourceMap and never spoofed headers or XFF.
    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(
        b"GET / HTTP/1.1\r\nHost: elektrine.test\r\nX-Elektrine-Edge-Local-Port: 54321\r\nX-Elektrine-Edge-Source: spoofed\r\nX-Elektrine-Edge-Source-Auth: deadbeef\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let resp1 = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
    let want = format!("src={expected_tok}|auth={expected_auth}|xff=");
    assert!(resp1.ends_with(&want), "unexpected platform resp: {resp1}");

    // Third-party customer origin gets NEITHER edge source token NOR spoofed headers NOR XFF.
    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    c2.write_all(
        b"GET / HTTP/1.1\r\nHost: customer.test\r\nX-Elektrine-Edge-Local-Port: 54321\r\nX-Elektrine-Edge-Source: spoofed\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let resp2 = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
    assert!(resp2.ends_with("src=|auth=|xff="), "unexpected customer resp: {resp2}");

    // Missing ConnSourceMap entry on loopback must NEVER emit a shared hash(127.0.0.1) token.
    let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
    c3.write_all(
        b"GET / HTTP/1.1\r\nHost: elektrine.test\r\nX-Elektrine-Edge-Local-Port: 59999\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let resp3 = String::from_utf8_lossy(&read_raw_http_response(&mut c3).await).into_owned();
    assert!(resp3.ends_with("src=|auth=|xff="), "unexpected loopback fallback resp: {resp3}");
}

#[test]
fn atomine_edge_gate_exempts_api_federation_and_health_endpoints() {
    assert!(is_atomine_exempt("/health", &[]));
    assert!(is_atomine_exempt("/api/edge/attestations", &[]));
    assert!(is_atomine_exempt("/.well-known/webfinger?resource=acct:a@b", &[]));
    assert!(is_atomine_exempt("/users/alice", &[]));
    assert!(is_atomine_exempt("/users/alice/inbox", &[]));
    assert!(is_atomine_exempt("/users/alice/followers", &[]));
    assert!(is_atomine_exempt("/relay", &[]));
    assert!(is_atomine_exempt("/relay/inbox", &[]));
    assert!(is_atomine_exempt("/activities/123", &[]));
    assert!(is_atomine_exempt("/contexts/456", &[]));
    assert!(is_atomine_exempt("/tags/elixir", &[]));
    assert!(is_atomine_exempt("/media_proxy/sig/abc", &[]));
    assert!(is_atomine_exempt("/dav/calendars/", &[]));
    assert!(is_atomine_exempt("/calendars", &[]));
    assert!(is_atomine_exempt("/calendars/alice/default/", &[]));
    assert!(!is_atomine_exempt("/calendar", &[]));
    assert!(is_atomine_exempt("/addressbooks", &[]));
    assert!(is_atomine_exempt("/addressbooks/alice/contacts/", &[]));
    assert!(is_atomine_exempt("/principals/users/alice", &[]));
    assert!(is_atomine_exempt("/soma-dav/alice/notes.txt", &[]));
    assert!(is_atomine_exempt("/drive-dav/alice/notes.txt", &[]));
    assert!(is_atomine_exempt("/mail/config-v1.1.xml", &[]));
    assert!(is_atomine_exempt("/autoconfig/v1.1/config-v1.1.xml", &[]));
    assert!(is_atomine_exempt("/autodiscover/autodiscover.xml", &[]));
    assert!(is_atomine_exempt("/mail.mobileconfig", &[]));
    assert!(is_atomine_exempt("/changelog.xml", &[]));
    assert!(is_atomine_exempt("/changelog.json", &[]));
    assert!(is_atomine_exempt("/finances.json", &[]));
    assert!(is_atomine_exempt("/alice.rss", &[]));
    assert!(!is_atomine_exempt("/.rss", &[]));
    assert!(!is_atomine_exempt("/some/nested/feed.rss", &[]));
    assert!(is_atomine_exempt_request("POST", "/unsubscribe/tok123", &[]));
    assert!(!is_atomine_exempt_request("GET", "/unsubscribe/tok123", &[]));
    assert!(!is_atomine_exempt_request("POST", "/unsubscribe/confirm/tok123", &[]));
    assert!(is_atomine_exempt("/dns-query", &[]));
    assert!(is_atomine_exempt(
        "/dns-query/ea94158d7892795a34a03bfb5fa77746?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB",
        &[]
    ));
    assert!(is_atomine_exempt("/dns-query/oblivious", &[]));
    assert!(is_atomine_exempt("/oauth/token", &[]));
    assert!(is_atomine_exempt("/assets/app.js", &[]));
    assert!(is_atomine_exempt("/wasm/elektrine_wasm.js", &[]));
    assert!(is_atomine_exempt("/wasm/crypto_worker.js", &[]));
    assert!(is_atomine_exempt("/wasm/elektrine_wasm_bg.wasm", &[]));
    assert!(is_atomine_exempt("/sw.js", &[]));
    assert!(is_atomine_exempt("/fonts/Geist-latin.woff2", &[]));
    assert!(is_atomine_exempt("/nodeinfo/2.0", &[]));
    assert!(is_atomine_exempt("/elektrined/SHA256SUMS", &[]));
    assert!(is_atomine_exempt("/iwa/elektrine.swbn", &[]));
    assert!(is_atomine_exempt("/iwa/update_manifest.json", &[]));
    assert!(!is_atomine_exempt("/iwa", &[]));
    assert!(is_atomine_exempt(
        "/elektrine/elektrine.git/info/refs?service=git-upload-pack",
        &[]
    ));
    assert!(is_atomine_exempt("/elektrine/elektrine.git/git-upload-pack", &[]));
    assert!(is_atomine_exempt(
        "/elektrine/elektrine.git/info/lfs/objects/batch",
        &[]
    ));
    assert!(is_atomine_exempt("/openapi/v1.yaml", &[]));
    assert!(is_atomine_exempt("/models/avatar.glb", &[]));
    // Header-based 1-header bypasses MUST NEVER exempt non-API routes.
    assert!(!is_atomine_exempt(
        "/some-page",
        &[("Authorization".to_string(), "Bearer tok".to_string())]
    ));
    assert!(!is_atomine_exempt(
        "/app",
        &[("Authorization".to_string(), "x".to_string())]
    ));
    assert!(!is_atomine_exempt(
        "/app",
        &[("Authorization".to_string(), "PrivateToken token=abc".to_string())]
    ));
    assert!(!is_atomine_exempt(
        "/app",
        &[("Authorization".to_string(), "AttestedRLN token=abc".to_string())]
    ));
    assert!(!is_atomine_exempt(
        "/app",
        &[("X-API-Key".to_string(), "1".to_string())]
    ));
    assert!(!is_atomine_exempt(
        "/app",
        &[("Signature".to_string(), "keyId=\"k\"".to_string())]
    ));
    assert!(!is_atomine_exempt(
        "/app",
        &[("Accept".to_string(), "application/json".to_string())]
    ));
    // Pure ActivityPub Accept on platform origins is exempt ONLY on explicit
    // ActivityPub endpoints (actor/object/outbox/inbox/webfinger/nodeinfo),
    // never on arbitrary paths or when browser text/html or */* is present.
    assert!(is_atomine_exempt(
        "/@alice",
        &[("Accept".to_string(), "application/activity+json".to_string())]
    ));
    assert!(!is_atomine_exempt(
        "/alice",
        &[("Accept".to_string(), "application/activity+json".to_string())]
    ));
    assert!(!is_atomine_exempt(
        "/login",
        &[("Accept".to_string(), "application/activity+json".to_string())]
    ));
    assert!(!is_atomine_exempt(
        "/@alice",
        &[(
            "Accept".to_string(),
            "text/html,application/activity+json,*/*".to_string()
        )]
    ));
    assert!(!is_atomine_exempt("/app", &[]));
    assert!(!is_atomine_exempt(
        "/app",
        &[("Accept".to_string(), "text/html,application/xhtml+xml,*/*".to_string())]
    ));
}

#[tokio::test]
async fn atomine_edge_gate_challenges_platform_origin_and_clears_after_pow() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5))
            .await
            .unwrap();
        let _ = write_http_response(&mut sock, 200, "text/plain", b"PLATFORM_CLEARED").await;
    });

    let mut platform = public_origin("elektrine.test", origin_addr.port());
    platform.origin_type = "platform".to_string();
    platform.atomine_gate = true;
    let mut table = OriginTable::default();
    table.insert_for_test(platform);

    let gate = Arc::new(AtomineEdgeGate::from_seed_for_test([0x55u8; 32], 4));
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-pow-plat", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{}", origin_addr.port())),
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(true, gate);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(
        b"GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: TestUA\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let html = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
    let marker = "name=\"challenge\" value=\"";
    let start = html.find(marker).expect("platform challenge missing") + marker.len();
    let end = html[start..].find('"').unwrap() + start;
    let challenge = &html[start..end];
    let solution = solve_test_pow(challenge, 4);

    let body = format!("challenge={challenge}&solution={solution}&return_to=%2F");
    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    let post = format!(
        "POST /__atomine_edge/verify HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: TestUA\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    c2.write_all(post.as_bytes()).await.unwrap();
    let verify_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
    assert!(verify_resp.starts_with("HTTP/1.1 303 "));
    let cookie_prefix = format!("Set-Cookie: {ATOMINE_COOKIE_NAME}=");
    let cstart = verify_resp.find(&cookie_prefix).unwrap() + "Set-Cookie: ".len();
    let cend = verify_resp[cstart..].find(';').unwrap() + cstart;
    let cookie_kv = &verify_resp[cstart..cend];

    let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
    let get2 = format!(
        "GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: TestUA\r\nCookie: {cookie_kv}\r\nConnection: close\r\n\r\n"
    );
    c3.write_all(get2.as_bytes()).await.unwrap();
    let final_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c3).await).into_owned();
    assert!(final_resp.ends_with("PLATFORM_CLEARED"));
}

#[tokio::test]
async fn edge_unfurl_serves_direct_and_ohttp_without_contacting_origin() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_bg = origin_hits.clone();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin_listener.accept().await {
            origin_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = write_http_response(&mut sock, 200, "text/plain", b"ORIGIN").await;
        }
    });

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let (head, _) = read_http_head(&mut sock, 16384, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(head.path, "/news?id=7");
            let html = b"<!doctype html><html><head><title>Zero Origin News</title><meta property=\"og:description\" content=\"No origin DB saw this URL\"></head></html>";
            let _ = write_http_response(&mut sock, 200, "text/html; charset=utf-8", html).await;
        }
    });

    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-unfurl-snp", 5, None));
    let state = EdgeProxyState::new(
        identity.clone(),
        Arc::new(RwLock::new(OriginTable::default())),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{origin_port}")),
    )
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)))
    .with_unfurl_config(
        UnfurlConfig::default()
            .with_jitter_range_ms(0, 0)
            .with_allow_private_targets_for_test(true),
    );

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1. Direct POST /_edge/unfurl
    let payload = serde_json::json!({
        "url": format!("http://127.0.0.1:{target_port}/news?id=7&utm_source=leak&fbclid=xyz"),
        "strip_canary": true
    })
    .to_string();
    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    let req1 = format!(
        "POST /_edge/unfurl HTTP/1.1\r\nHost: edge\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    c1.write_all(req1.as_bytes()).await.unwrap();
    let raw1 = read_raw_http_response(&mut c1).await;
    let parsed1 = parse_http_response(&raw1).unwrap();
    assert_eq!(parsed1.status, 200);
    let json1: unfurl::UnfurlResponse = serde_json::from_slice(&parsed1.body).unwrap();
    assert_eq!(json1.title.as_deref(), Some("Zero Origin News"));
    assert_eq!(json1.fetched_by_site, "edge-unfurl-snp");
    assert!(json1.canary_warning);
    assert_eq!(json1.canary_params_stripped, vec!["utm_source", "fbclid"]);

    // 2. OHTTP-encapsulated POST /_edge/unfurl via POST /ohttp (never hits origin!)
    let bhttp_req = encode_bhttp_request(&BhttpRequest {
        method: "POST".to_string(),
        scheme: "https".to_string(),
        authority: "elektrine.com".to_string(),
        path: "/_edge/unfurl".to_string(),
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        body: payload.into_bytes(),
    })
    .unwrap();
    let eph_sk = [0x91u8; 32];
    let (enc_req, client_ctx) =
        encapsulate_request_deterministic(&identity.ohttp_key_config, &eph_sk, &bhttp_req)
            .unwrap();

    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    let req2 = format!(
        "POST /ohttp HTTP/1.1\r\nHost: edge\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        enc_req.len()
    );
    c2.write_all(req2.as_bytes()).await.unwrap();
    c2.write_all(&enc_req).await.unwrap();
    let raw2 = read_raw_http_response(&mut c2).await;
    let parsed2 = parse_http_response(&raw2).unwrap();
    assert_eq!(parsed2.status, 200);
    let dec_bhttp = decapsulate_response(&client_ctx, &parsed2.body).unwrap();
    let inner = decode_bhttp_response(&dec_bhttp).unwrap();
    assert_eq!(inner.status, 200);
    let json2: unfurl::UnfurlResponse = serde_json::from_slice(&inner.body).unwrap();
    assert_eq!(json2.title.as_deref(), Some("Zero Origin News"));
    assert_eq!(json2.description.as_deref(), Some("No origin DB saw this URL"));
    assert_eq!(json2.fetched_by_site, "edge-unfurl-snp");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn edge_unfurl_rejects_ssrf_private_ip_with_403() {
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-unfurl-ssrf", 1, None)),
        Arc::new(RwLock::new(OriginTable::default())),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_unfurl_config(UnfurlConfig::default().with_jitter_range_ms(0, 0));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let payload = r#"{"url":"http://169.254.169.254/latest/meta-data/","strip_canary":true}"#;
    let mut c = TcpStream::connect(edge_addr).await.unwrap();
    let req = format!(
        "POST /_edge/unfurl HTTP/1.1\r\nHost: edge\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    c.write_all(req.as_bytes()).await.unwrap();
    let raw = read_raw_http_response(&mut c).await;
    let parsed = parse_http_response(&raw).unwrap();
    assert_eq!(parsed.status, 403);
    let body: serde_json::Value = serde_json::from_slice(&parsed.body).unwrap();
    assert_eq!(body["error"], "forbidden_ip");
}

#[tokio::test]
async fn blind_ohttp_relay_forwards_opaque_bytes_strips_ip_headers_and_handles_cors() {
    let opaque_req = b"\x01\x00\x20\x00\x01\x00\x01OPAQUE_ENCRYPTED_FOR_OTHER_GATEWAY_KEY".to_vec();
    let opaque_res = b"\xde\xad\xbe\xefOPAQUE_OHTTP_RESPONSE_BYTES".to_vec();

    let expected_req = opaque_req.clone();
    let gateway_res = opaque_res.clone();
    let gateway_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_port = gateway_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = gateway_listener.accept().await.unwrap();
        let (head, leftover) =
            read_http_head(&mut sock, 65536, Duration::from_secs(5))
                .await
                .unwrap();
        assert_eq!(head.method, "POST");
        assert_eq!(head.path, "/api/ohttp");
        assert_eq!(
            first_header(&head.headers, "content-type"),
            Some("message/ohttp-req")
        );
        for forbidden in [
            "x-forwarded-for",
            "x-real-ip",
            "forwarded",
            "x-elektrine-edge-source",
            "cf-connecting-ip",
            "true-client-ip",
            "cookie",
            "user-agent",
        ] {
            assert!(
                first_header(&head.headers, forbidden).is_none(),
                "blind OHTTP relay leaked header {forbidden}"
            );
        }
        let body = read_bounded_body(&mut sock, &head.headers, leftover, 65536)
            .await
            .unwrap();
        assert_eq!(body, expected_req);
        let _ = write_http_response(&mut sock, 200, "message/ohttp-res", &gateway_res).await;
    });

    // Relay uses its own unrelated keypair (proving it NEVER tries to decrypt the body).
    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-blind-relay", 9, None));
    let state = EdgeProxyState::new(
        identity,
        Arc::new(RwLock::new(OriginTable::default())),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_ohttp_gateway_url(Some(format!("http://127.0.0.1:{gateway_port}/api/ohttp")));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1. CORS preflight OPTIONS /ohttp/relay
    let mut opt_client = TcpStream::connect(edge_addr).await.unwrap();
    opt_client
        .write_all(
            b"OPTIONS /ohttp/relay HTTP/1.1\r\nHost: relay.example\r\nOrigin: https://elektrine.com\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: Content-Type\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let opt_raw = read_raw_http_response(&mut opt_client).await;
    let opt_resp = parse_http_response(&opt_raw).unwrap();
    assert_eq!(opt_resp.status, 204);
    assert_eq!(
        first_header(&opt_resp.headers, "access-control-allow-origin"),
        Some("*")
    );
    assert_eq!(
        first_header(&opt_resp.headers, "access-control-allow-methods"),
        Some("POST, OPTIONS")
    );
    assert_eq!(
        first_header(&opt_resp.headers, "access-control-allow-headers"),
        Some("Content-Type")
    );
    assert_eq!(
        first_header(&opt_resp.headers, "cache-control"),
        Some("no-store")
    );

    // 1b. GET /ohttp/relay returns 405 Method Not Allowed instead of 404 Unknown host
    let mut get_client = TcpStream::connect(edge_addr).await.unwrap();
    get_client
        .write_all(
            b"GET /ohttp/relay HTTP/1.1\r\nHost: relay.example\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let get_raw = read_raw_http_response(&mut get_client).await;
    let get_resp = parse_http_response(&get_raw).unwrap();
    assert_eq!(get_resp.status, 405);
    assert!(
        String::from_utf8_lossy(&get_resp.body).contains("Blind OHTTP Relay (RFC 9458)"),
        "unexpected body: {}",
        String::from_utf8_lossy(&get_resp.body)
    );

    // 2. Reject invalid Content-Type with 415 + CORS
    let mut bad_ct_client = TcpStream::connect(edge_addr).await.unwrap();
    bad_ct_client
        .write_all(
            b"POST /ohttp/relay HTTP/1.1\r\nHost: relay.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await
        .unwrap();
    let bad_ct_raw = read_raw_http_response(&mut bad_ct_client).await;
    let bad_ct_resp = parse_http_response(&bad_ct_raw).unwrap();
    assert_eq!(bad_ct_resp.status, 415);
    assert_eq!(
        first_header(&bad_ct_resp.headers, "access-control-allow-origin"),
        Some("*")
    );

    // 3. Blind POST /ohttp/relay forwards opaque bytes & strips all IP headers
    let mut relay_client = TcpStream::connect(edge_addr).await.unwrap();
    let req_head = format!(
        concat!(
            "POST /ohttp/relay HTTP/1.1\r\n",
            "Host: relay.example\r\n",
            "Origin: https://elektrine.com\r\n",
            "Content-Type: message/ohttp-req\r\n",
            "X-Forwarded-For: 203.0.113.55\r\n",
            "X-Real-IP: 203.0.113.55\r\n",
            "Forwarded: for=203.0.113.55\r\n",
            "X-Elektrine-Edge-Source: spoofed-source\r\n",
            "CF-Connecting-IP: 203.0.113.55\r\n",
            "True-Client-IP: 203.0.113.55\r\n",
            "Cookie: session=secret\r\n",
            "User-Agent: SecretBrowser/1.0\r\n",
            "Content-Length: {}\r\n",
            "Connection: close\r\n\r\n"
        ),
        opaque_req.len()
    );
    relay_client.write_all(req_head.as_bytes()).await.unwrap();
    relay_client.write_all(&opaque_req).await.unwrap();
    let relay_raw = read_raw_http_response(&mut relay_client).await;
    let relay_resp = parse_http_response(&relay_raw).unwrap();
    assert_eq!(relay_resp.status, 200);
    assert_eq!(
        first_header(&relay_resp.headers, "content-type"),
        Some("message/ohttp-res")
    );
    assert_eq!(
        first_header(&relay_resp.headers, "access-control-allow-origin"),
        Some("*")
    );
    assert_eq!(
        first_header(&relay_resp.headers, "access-control-allow-methods"),
        Some("POST, OPTIONS")
    );
    assert_eq!(
        first_header(&relay_resp.headers, "access-control-allow-headers"),
        Some("Content-Type")
    );
    assert_eq!(
        first_header(&relay_resp.headers, "cache-control"),
        Some("no-store")
    );
    assert_eq!(relay_resp.body, opaque_res);

    // 4. GET /.well-known/ohttp-gateway also serves CORS headers
    let mut wk_client = TcpStream::connect(edge_addr).await.unwrap();
    wk_client
        .write_all(
            b"GET /.well-known/ohttp-gateway HTTP/1.1\r\nHost: relay.example\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let wk_raw = read_raw_http_response(&mut wk_client).await;
    let wk_resp = parse_http_response(&wk_raw).unwrap();
    assert_eq!(wk_resp.status, 200);
    assert_eq!(
        first_header(&wk_resp.headers, "content-type"),
        Some("application/ohttp-keys")
    );
    assert_eq!(
        first_header(&wk_resp.headers, "access-control-allow-origin"),
        Some("*")
    );
}

fn format_utc_hour(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let hour = (unix_secs % 86_400) / 3600;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}")
}

#[tokio::test]
async fn atomine_gate_blocks_auth_header_bypass_and_allows_attested_rln() {
    use data_encoding::BASE64URL_NOPAD;
    use ed25519_dalek::{Signer, SigningKey};
    use elektrine_core::attested_rln::{
        RLN_PROTOCOL_VERSION, RlnRootBundle, RlnRootSignature, RlnWitness, bytes_to_fe4,
        canonical_root_bundle_payload, commit_identity, derive_scope, fe4_to_hex,
        hash_message, merkle_root_and_path, prove_rln,
    };

    use crate::attested_rln::{AttestedRlnEnvelope, RlnTrustedKeyEntry};

    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = origin_hits.clone();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin_listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5)).await;
            let _ = write_http_response(&mut sock, 200, "text/plain", b"ORIGIN_SECRET").await;
        }
    });

    // Build Attested RLN trusted issuer key + valid proof + same-slot double-spend proof.
    let rln_sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let rln_secret = bytes_to_fe4(b"proxy-rln-test\0", b"alice");
    let commitment = commit_identity(&rln_secret);
    let other = commit_identity(&bytes_to_fe4(b"proxy-rln-test\0", b"bob"));
    let (root, siblings, bits) = merkle_root_and_path(&[other, commitment], 1).unwrap();
    let now = AtomineEdgeGate::unix_now();
    let epoch = format_utc_hour(now);
    let mut root_bundle = RlnRootBundle {
        version: RLN_PROTOCOL_VERSION.to_string(),
        tier: "vdf".to_string(),
        tree_id: "tree-test".to_string(),
        epoch: epoch.clone(),
        leaf_count: 2,
        merkle_root_hex: fe4_to_hex(&root),
        issued_at: now.saturating_sub(10),
        expires_at: now + 3600,
        signatures: Vec::new(),
    };
    let bundle_sig = rln_sk.sign(canonical_root_bundle_payload(&root_bundle).as_bytes());
    root_bundle.signatures.push(RlnRootSignature {
        key_id: "monarch-test".to_string(),
        signer: "monarch-ca-sev-snp".to_string(),
        signature_b64url: BASE64URL_NOPAD.encode(bundle_sig.to_bytes().as_slice()),
    });
    let scope = derive_scope("gated.example", &epoch, 0);
    let p1 = prove_rln(
        &RlnWitness {
            secret: rln_secret,
            merkle_siblings: siblings.clone(),
            merkle_path_bits: bits.clone(),
        },
        &root,
        &scope,
        &hash_message(b"GET /app/1"),
    )
    .unwrap();
    let env1 = AttestedRlnEnvelope {
        proof: p1,
        root_bundle: root_bundle.clone(),
        epoch: epoch.clone(),
        slot: 0,
        message: "GET /app/1".to_string(),
    };
    let rln_hdr1 = format!(
        "AttestedRLN token=\"{}\"",
        BASE64URL_NOPAD.encode(serde_json::to_vec(&env1).unwrap().as_slice())
    );

    let p2 = prove_rln(
        &RlnWitness {
            secret: rln_secret,
            merkle_siblings: siblings,
            merkle_path_bits: bits,
        },
        &root,
        &scope,
        &hash_message(b"GET /app/2"),
    )
    .unwrap();
    let env2 = AttestedRlnEnvelope {
        proof: p2,
        root_bundle,
        epoch,
        slot: 0,
        message: "GET /app/2".to_string(),
    };
    let rln_hdr2 = format!(
        "AttestedRLN token=\"{}\"",
        BASE64URL_NOPAD.encode(serde_json::to_vec(&env2).unwrap().as_slice())
    );

    let mut gated = public_origin("gated.example", origin_port);
    gated.atomine_gate = true;
    let mut table = OriginTable::default();
    table.insert_for_test(gated);
    table.set_attested_rln_keys_for_test(
        vec![RlnTrustedKeyEntry {
            key_id: "monarch-test".to_string(),
            pubkey_b64url: BASE64URL_NOPAD.encode(rln_sk.verifying_key().as_bytes()),
        }],
        1,
    );

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-rln", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(true, Arc::new(AtomineEdgeGate::from_seed_for_test([0x22u8; 32], 4)));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1. `Authorization: x`, `X-API-Key: 1`, and `Accept: application/json` MUST NOT bypass Atomine PoW.
    for extra_hdr in [
        "Authorization: x",
        "X-API-Key: 1",
        "Accept: application/json",
        "Signature: keyId=\"spoof\"",
    ] {
        let mut c = TcpStream::connect(edge_addr).await.unwrap();
        let req = format!(
            "GET /app HTTP/1.1\r\nHost: gated.example\r\n{extra_hdr}\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = String::from_utf8_lossy(&read_raw_http_response(&mut c).await).into_owned();
        assert!(
            !resp.contains("ORIGIN_SECRET") && resp.contains("name=\"challenge\""),
            "header `{extra_hdr}` bypassed Atomine PoW! resp={resp}"
        );
    }
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 2. Invalid AttestedRLN token MUST be rejected with 403 (never bypasses PoW).
    let mut c_bad_rln = TcpStream::connect(edge_addr).await.unwrap();
    c_bad_rln
        .write_all(
            b"GET /app HTTP/1.1\r\nHost: gated.example\r\nAuthorization: AttestedRLN token=\"bm90LXZhbGlk\"\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let bad_rln_resp =
        String::from_utf8_lossy(&read_raw_http_response(&mut c_bad_rln).await).into_owned();
    assert!(bad_rln_resp.starts_with("HTTP/1.1 403 "), "resp={bad_rln_resp}");
    assert!(bad_rln_resp.contains("rln_rejected"));
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 3. Valid Attested RLN proof rejects mismatched request path/method, passes on exact
    //    "{METHOD} {path}", and same-slot double-spend on a second path triggers Shamir slash (403).
    let mut c_rln_wrong = TcpStream::connect(edge_addr).await.unwrap();
    let rln_req_wrong = format!(
        "GET /app/wrong HTTP/1.1\r\nHost: gated.example\r\nAuthorization: {rln_hdr1}\r\nConnection: close\r\n\r\n"
    );
    c_rln_wrong.write_all(rln_req_wrong.as_bytes()).await.unwrap();
    let rln_resp_wrong =
        String::from_utf8_lossy(&read_raw_http_response(&mut c_rln_wrong).await).into_owned();
    assert!(rln_resp_wrong.starts_with("HTTP/1.1 403 "), "resp={rln_resp_wrong}");
    assert!(rln_resp_wrong.contains("request_binding_mismatch"), "resp={rln_resp_wrong}");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    let mut c_rln1 = TcpStream::connect(edge_addr).await.unwrap();
    let rln_req1 = format!(
        "GET /app/1 HTTP/1.1\r\nHost: gated.example\r\nAuthorization: {rln_hdr1}\r\nConnection: close\r\n\r\n"
    );
    c_rln1.write_all(rln_req1.as_bytes()).await.unwrap();
    let rln_resp1 =
        String::from_utf8_lossy(&read_raw_http_response(&mut c_rln1).await).into_owned();
    assert!(rln_resp1.ends_with("ORIGIN_SECRET"), "valid AttestedRLN failed: {rln_resp1}");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    let mut c_rln2 = TcpStream::connect(edge_addr).await.unwrap();
    let rln_req2 = format!(
        "GET /app/2 HTTP/1.1\r\nHost: gated.example\r\nAuthorization: {rln_hdr2}\r\nConnection: close\r\n\r\n"
    );
    c_rln2.write_all(rln_req2.as_bytes()).await.unwrap();
    let rln_resp2 =
        String::from_utf8_lossy(&read_raw_http_response(&mut c_rln2).await).into_owned();
    assert!(rln_resp2.starts_with("HTTP/1.1 403 "), "expected slash 403, got {rln_resp2}");
    assert!(rln_resp2.contains("rln_slashed"), "expected rln_slashed, got {rln_resp2}");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn tls_allow_and_unfurl_enforce_access_control_and_rate_limits() {
    assert!(!is_tls_allow_permitted("203.0.113.5".parse().unwrap(), &[]));
    assert!(is_tls_allow_permitted("127.0.0.1".parse().unwrap(), &[]));
    assert!(!is_tls_allow_permitted(
        "127.0.0.1".parse().unwrap(),
        &[("X-Forwarded-Proto".to_string(), "https".to_string())]
    ));
    assert!(!is_tls_allow_permitted(
        "127.0.0.1".parse().unwrap(),
        &[(EDGE_LOCAL_PORT_HEADER.to_string(), "55555".to_string())]
    ));

    let mut table = OriginTable::default();
    table.insert_for_test(public_origin("allowed.example", 8080));
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-acl", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_site_token(Some(Zeroizing::new("ess_valid_token".to_string())))
    .with_endpoint_rate_limits(2, 2)
    .with_unfurl_config(UnfurlConfig::default().with_jitter_range_ms(0, 0));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // Caddy-proxied `/_edge/tls/allow` MUST return 403 even over loopback.
    let mut c_tls = TcpStream::connect(edge_addr).await.unwrap();
    c_tls
        .write_all(
            b"GET /_edge/tls/allow?domain=allowed.example HTTP/1.1\r\nHost: allowed.example\r\nX-Forwarded-Proto: https\r\nX-Elektrine-Edge-Local-Port: 41234\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let r_tls = String::from_utf8_lossy(&read_raw_http_response(&mut c_tls).await).into_owned();
    assert!(r_tls.starts_with("HTTP/1.1 403 "), "proxied tls/allow must be 403: {r_tls}");

    // Unauthenticated Caddy-proxied `POST /_edge/unfurl` MUST return 403.
    let payload = r#"{"url":"http://169.254.169.254/","strip_canary":true}"#;
    let mut c_unauth = TcpStream::connect(edge_addr).await.unwrap();
    let unauth_req = format!(
        "POST /_edge/unfurl HTTP/1.1\r\nHost: edge\r\nX-Forwarded-Proto: https\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    c_unauth.write_all(unauth_req.as_bytes()).await.unwrap();
    let r_unauth = parse_http_response(&read_raw_http_response(&mut c_unauth).await).unwrap();
    assert_eq!(r_unauth.status, 403);
    assert!(String::from_utf8_lossy(&r_unauth.body).contains("unfurl_forbidden"));

    // Direct loopback `/_edge/unfurl` is rate-limited after 2 requests -> 3rd gets 429.
    for expected_status in [403u16, 403u16, 429u16] {
        let mut c = TcpStream::connect(edge_addr).await.unwrap();
        let req = format!(
            "POST /_edge/unfurl HTTP/1.1\r\nHost: edge\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let parsed = parse_http_response(&read_raw_http_response(&mut c).await).unwrap();
        assert_eq!(parsed.status, expected_status);
    }
}

#[tokio::test]
async fn ohttp_rejects_unknown_authority_and_enforces_rate_limiter() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = origin_hits.clone();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin_listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5)).await;
            let _ = write_http_response(&mut sock, 200, "text/plain", b"UPSTREAM_OK").await;
        }
    });

    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-ohttp-acl", 7, None));
    let state = EdgeProxyState::new(
        identity.clone(),
        Arc::new(RwLock::new(OriginTable::default())),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{origin_port}")),
    )
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)))
    .with_endpoint_rate_limits(10, 2);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let send_ohttp = |authority: &str, seed: u8| {
        let id = identity.clone();
        let auth = authority.to_string();
        async move {
            let bhttp_req = encode_bhttp_request(&BhttpRequest {
                method: "GET".to_string(),
                scheme: "https".to_string(),
                authority: auth,
                path: "/test".to_string(),
                headers: vec![],
                body: Vec::new(),
            })
            .unwrap();
            let (enc_req, client_ctx) =
                encapsulate_request_deterministic(&id.ohttp_key_config, &[seed; 32], &bhttp_req)
                    .unwrap();
            let mut c = TcpStream::connect(edge_addr).await.unwrap();
            let req = format!(
                "POST /ohttp HTTP/1.1\r\nHost: edge\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                enc_req.len()
            );
            c.write_all(req.as_bytes()).await.unwrap();
            c.write_all(&enc_req).await.unwrap();
            let resp = parse_http_response(&read_raw_http_response(&mut c).await).unwrap();
            (resp, client_ctx)
        }
    };

    // 1. Unknown attacker-controlled authority MUST be rejected (inner 404, 0 hits to upstream).
    let (outer1, ctx1) = send_ohttp("evil.attacker.example", 0x11).await;
    assert_eq!(outer1.status, 200);
    let inner1 = decode_bhttp_response(&decapsulate_response(&ctx1, &outer1.body).unwrap()).unwrap();
    assert_eq!(inner1.status, 404);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 2. Authority matching default_ohttp_upstream host IS allowed.
    let (outer2, ctx2) = send_ohttp(&format!("127.0.0.1:{origin_port}"), 0x22).await;
    assert_eq!(outer2.status, 200);
    let inner2 = decode_bhttp_response(&decapsulate_response(&ctx2, &outer2.body).unwrap()).unwrap();
    assert_eq!(inner2.status, 200);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 3. 3rd request exceeds ohttp_rate_limit_per_min=2 -> outer 429 Too Many Requests.
    let (outer3, _) = send_ohttp(&format!("127.0.0.1:{origin_port}"), 0x33).await;
    assert_eq!(outer3.status, 429);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn bounded_upstream_response_rejects_oversized_and_stalled_streams() {
    let oversized = vec![b'A'; 1025];
    let mut cursor = std::io::Cursor::new(oversized);
    assert!(
        read_bounded_upstream_response(&mut cursor, 1024, Duration::from_secs(1))
            .await
            .is_err()
    );

    let exact = vec![b'B'; 1024];
    let mut ok_cursor = std::io::Cursor::new(exact.clone());
    let read_back = read_bounded_upstream_response(&mut ok_cursor, 1024, Duration::from_secs(1))
        .await
        .expect("exact limit succeeds");
    assert_eq!(read_back, exact);

    // Stalled upstream hits read timeout instead of hanging indefinitely.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _server = tokio::spawn(async move {
        let (_sock, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let mut client = TcpStream::connect(addr).await.unwrap();
    assert!(
        read_bounded_upstream_response(&mut client, 1024, Duration::from_millis(50))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn nested_two_hop_ohttp_forwards_to_allowlisted_peer_relay_and_rejects_unlisted() {
    // Mock Hop 2 (/ohttp/relay) that echoes back a fake message/ohttp-res
    // and verifies zero client identifying headers leaked across hops.
    let hop2_hits = Arc::new(AtomicUsize::new(0));
    let hop2_hits_bg = hop2_hits.clone();
    let hop2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop2_port = hop2_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = hop2_listener.accept().await {
            let (head, leftover) =
                read_http_head(&mut sock, 65536, Duration::from_secs(5))
                    .await
                    .unwrap();
            let body = read_bounded_body(&mut sock, &head.headers, leftover, 65536)
                .await
                .unwrap();
            assert_eq!(head.method, "POST");
            assert_eq!(head.path, "/ohttp/relay");
            assert!(first_header(&head.headers, "x-forwarded-for").is_none());
            assert!(first_header(&head.headers, "x-secret-client-leak").is_none());
            assert_eq!(body, b"INNER_OPAQUE_OHTTP_REQ");
            hop2_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = write_http_response(
                &mut sock,
                200,
                "message/ohttp-res",
                b"INNER_OPAQUE_OHTTP_RES",
            )
            .await;
        }
    });

    let mut table = OriginTable::default();
    table.insert_ohttp_relay_for_test(
        "hop2.nodes.elektrine.net",
        &format!("http://127.0.0.1:{hop2_port}/ohttp/relay"),
    );

    let hop1_identity = Arc::new(EdgeRuntimeIdentity::generate(
        "hop1.nodes.elektrine.net",
        9,
        None,
    ));
    let mut hop1_state = EdgeProxyState::new(
        hop1_identity.clone(),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    );
    hop1_state.allow_private_origins = true;

    let hop1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop1_addr = hop1_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(hop1_listener, hop1_state).await;
    });

    let send_nested = |target_authority: &str, seed: u8| {
        let id = hop1_identity.clone();
        let auth = target_authority.to_string();
        async move {
            let bhttp_req = encode_bhttp_request(&BhttpRequest {
                method: "POST".to_string(),
                scheme: "https".to_string(),
                authority: auth,
                path: "/ohttp/relay".to_string(),
                headers: vec![
                    ("content-type".to_string(), "message/ohttp-req".to_string()),
                    ("x-secret-client-leak".to_string(), "must-strip".to_string()),
                ],
                body: b"INNER_OPAQUE_OHTTP_REQ".to_vec(),
            })
            .unwrap();
            let (enc_req, client_ctx) =
                encapsulate_request_deterministic(&id.ohttp_key_config, &[seed; 32], &bhttp_req)
                    .unwrap();
            let mut c = TcpStream::connect(hop1_addr).await.unwrap();
            let req = format!(
                "POST /ohttp HTTP/1.1\r\nHost: hop1.nodes.elektrine.net\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                enc_req.len()
            );
            c.write_all(req.as_bytes()).await.unwrap();
            c.write_all(&enc_req).await.unwrap();
            let resp = parse_http_response(&read_raw_http_response(&mut c).await).unwrap();
            (resp, client_ctx)
        }
    };

    // 1. Allowlisted peer relay succeeds and strips client headers.
    let (outer_ok, ctx_ok) = send_nested("hop2.nodes.elektrine.net", 0x41).await;
    assert_eq!(outer_ok.status, 200);
    let inner_ok =
        decode_bhttp_response(&decapsulate_response(&ctx_ok, &outer_ok.body).unwrap()).unwrap();
    assert_eq!(inner_ok.status, 200);
    assert_eq!(inner_ok.body, b"INNER_OPAQUE_OHTTP_RES");
    assert_eq!(hop2_hits.load(Ordering::SeqCst), 1);

    // 2. Unlisted relay authority is strictly rejected (403) with 0 outbound hits.
    let (outer_bad, ctx_bad) = send_nested("evil.attacker.example", 0x42).await;
    assert_eq!(outer_bad.status, 200);
    let inner_bad =
        decode_bhttp_response(&decapsulate_response(&ctx_bad, &outer_bad.body).unwrap())
            .unwrap();
    assert_eq!(inner_bad.status, 403);
    assert_eq!(hop2_hits.load(Ordering::SeqCst), 1);

    // 3. Self-looping to own hostname is strictly rejected (403).
    let (outer_self, ctx_self) = send_nested("hop1.nodes.elektrine.net", 0x43).await;
    assert_eq!(outer_self.status, 200);
    let inner_self =
        decode_bhttp_response(&decapsulate_response(&ctx_self, &outer_self.body).unwrap())
            .unwrap();
    assert_eq!(inner_self.status, 403);
}

#[test]
fn transient_accept_errors_do_not_crash_edge_listeners() {
    assert_eq!(
        classify_accept_error(&std::io::Error::from(std::io::ErrorKind::ConnectionAborted)),
        AcceptErrorAction::RetryImmediate
    );
    assert_eq!(
        classify_accept_error(&std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
        AcceptErrorAction::RetryImmediate
    );
    assert_eq!(
        classify_accept_error(&std::io::Error::from(std::io::ErrorKind::Interrupted)),
        AcceptErrorAction::RetryImmediate
    );
    #[cfg(unix)]
    {
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::EMFILE)),
            AcceptErrorAction::RetryWithBackoff
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::ENFILE)),
            AcceptErrorAction::RetryWithBackoff
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::ENOBUFS)),
            AcceptErrorAction::RetryWithBackoff
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::EPROTO)),
            AcceptErrorAction::RetryImmediate
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::EPERM)),
            AcceptErrorAction::RetryImmediate
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::EBADF)),
            AcceptErrorAction::Fatal
        );
    }
}

#[tokio::test]
async fn forward_http_times_out_on_stalled_tls_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hold_server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let tls = build_tls_connector();
    let started = std::time::Instant::now();
    let res = forward_http_with_timeouts(
        &tls,
        &format!("https://127.0.0.1:{}", addr.port()),
        "POST",
        "/_edge/site/v1/heartbeat",
        "elektrine.com",
        &[],
        b"{}",
        Duration::from_millis(80),
        Duration::from_millis(80),
    )
    .await;
    assert!(res.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "stalled TLS handshake should fail promptly, took {:?}",
        started.elapsed()
    );
    hold_server.abort();
}

#[test]
fn decode_chunked_body_rejects_usize_max_overflow_and_bad_hex() {
    assert!(decode_chunked_body(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n").is_err());
    assert!(decode_chunked_body(b"+5\r\nhello\r\n0\r\n\r\n").is_err());
    assert!(decode_chunked_body(b"5\r\nhelloXX0\r\n\r\n").is_err());
    assert_eq!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n").unwrap(), b"hello");
}

#[test]
fn h8_framing_and_connection_nomination_hardening() {
    // Connection header must never nominate Content-Length, Transfer-Encoding, or Host.
    let nominated = connection_nominated_headers(&[(
        "Connection".to_string(),
        "keep-alive, Content-Length, Transfer-Encoding, Host, X-Custom-Hop".to_string(),
    )]);
    assert_eq!(nominated, vec!["x-custom-hop".to_string()]);

    // Reject non-chunked TE + CL smuggling, duplicate TE, and signed CL.
    assert!(inspect_body_framing(&[
        ("Transfer-Encoding".to_string(), "gzip".to_string()),
        ("Content-Length".to_string(), "5".to_string()),
    ])
    .is_err());
    assert!(inspect_body_framing(&[
        ("Transfer-Encoding".to_string(), "chunked".to_string()),
        ("Transfer-Encoding".to_string(), "chunked".to_string()),
    ])
    .is_err());
    assert!(inspect_body_framing(&[(
        "Transfer-Encoding".to_string(),
        "gzip, chunked".to_string(),
    )])
    .is_err());
    assert!(inspect_body_framing(&[(
        "Content-Length".to_string(),
        "+10".to_string(),
    )])
    .is_err());
    assert_eq!(
        inspect_body_framing(&[(
            "Transfer-Encoding".to_string(),
            "chunked".to_string(),
        )]),
        Ok(BodyFraming::Chunked)
    );
}

#[tokio::test]
async fn h9_ohttp_scrubs_headers_blocks_blind_l4_and_enforces_atomine_gate() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let (head, leftover) =
            read_http_head(&mut sock, 65536, Duration::from_secs(5))
                .await
                .unwrap();
        let _ = read_bounded_body(&mut sock, &head.headers, leftover, 65536)
            .await
            .unwrap();
        assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-original-url")));
        assert!(!head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")));
        assert_eq!(first_header(&head.headers, "x-forwarded-proto"), Some("https"));
        assert_eq!(first_header(&head.headers, "x-elektrine-edge-proxy"), Some("1"));
        assert_eq!(first_header(&head.headers, "host"), Some("sub.wild.test"));
        let _ = write_http_response(&mut sock, 200, "text/plain", b"scrubbed-ok").await;
    });

    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-ohttp-sec", 5, None));
    let mut table_inner = OriginTable::default();
    let mut blind = public_origin("blind.test", origin_addr.port());
    blind.mode = "blind_l4".to_string();
    table_inner.insert_for_test(blind);

    let mut gated = public_origin("gated.test", origin_addr.port());
    gated.atomine_gate = true;
    table_inner.insert_for_test(gated);

    let mut wild = public_origin("*.wild.test", origin_addr.port());
    wild.origin_host_header = Some("*.wild.test".to_string());
    table_inner.insert_for_test(wild);

    let state = EdgeProxyState::new(
        identity.clone(),
        Arc::new(RwLock::new(table_inner)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(true, Arc::new(AtomineEdgeGate::generate(4)));

    let send_ohttp = |req: BhttpRequest, sk: [u8; 32]| {
        let identity = identity.clone();
        let state = state.clone();
        async move {
            let raw = encode_bhttp_request(&req).unwrap();
            let (enc, ctx) =
                encapsulate_request_deterministic(&identity.ohttp_key_config, &sk, &raw)
                    .unwrap();
            let (status, _, body) = handle_ohttp_request(
                &state,
                IpAddr::from([127, 0, 0, 1]),
                &[],
                "src-tok",
                &enc,
            )
            .await;
            assert_eq!(status, 200);
            let dec = decapsulate_response(&ctx, &body).unwrap();
            decode_bhttp_response(&dec).unwrap()
        }
    };

    // 1. blind_l4 rejected with 421
    let r_blind = send_ohttp(
        BhttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "blind.test".into(),
            path: "/".into(),
            headers: vec![],
            body: vec![],
        },
        [0x11; 32],
    )
    .await;
    assert_eq!(r_blind.status, 421);

    // 2. atomine_gate enforced on unauthenticated OHTTP
    let r_gated = send_ohttp(
        BhttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "gated.test".into(),
            path: "/private".into(),
            headers: vec![],
            body: vec![],
        },
        [0x22; 32],
    )
    .await;
    assert_eq!(r_gated.status, 403);

    // 3. wildcard origin_host_header guarded & untrusted headers scrubbed
    let r_wild = send_ohttp(
        BhttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "sub.wild.test".into(),
            path: "/ok".into(),
            headers: vec![
                ("X-Original-URL".into(), "/admin".into()),
                ("X-Forwarded-For".into(), "1.2.3.4".into()),
            ],
            body: vec![],
        },
        [0x33; 32],
    )
    .await;
    assert_eq!(r_wild.status, 200);
    assert_eq!(r_wild.body, b"scrubbed-ok");
}

#[tokio::test]
async fn m12_cache_buffer_overflow_flushes_already_buffered_bytes_intact() {
    let payload_len = MAX_CACHE_ENTRY_BYTES + 65_536;
    let expected_body: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
    let origin_body = expected_body.clone();

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5))
            .await
            .unwrap();
        // Omit Content-Length so proxy attempts to buffer for cache and hits overflow mid-stream.
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n";
        sock.write_all(head.as_bytes()).await.unwrap();
        sock.write_all(&origin_body).await.unwrap();
        sock.flush().await.unwrap();
    });

    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-cache-ovf", 6, None));
    let mut table_inner = OriginTable::default();
    table_inner.insert_for_test(public_origin("big.test", origin_addr.port()));
    table_inner.insert_rule_for_test(EdgeRuleEntry {
        id: 1,
        zone_id: 1,
        zone_domain: "big.test".to_string(),
        name: "cache-big".to_string(),
        priority: 1,
        match_cfg: RuleMatch::default(),
        action: serde_json::json!({ "type": "cache", "ttl_seconds": 60 }),
    });

    let state = EdgeProxyState::new(
        identity,
        Arc::new(RwLock::new(table_inner)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_cache(true, DEFAULT_CACHE_MAX_BYTES)
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let mut client = TcpStream::connect(edge_addr).await.unwrap();
    client
        .write_all(b"GET /huge HTTP/1.1\r\nHost: big.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let raw_resp = read_raw_http_response(&mut client).await;
    let parsed = parse_http_response(&raw_resp).unwrap();
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.body.len(), expected_body.len());
    assert_eq!(parsed.body, expected_body);
}

#[test]
fn platform_proxy_strips_browser_fingerprinting_headers_while_customer_sites_keep_them() {
    let headers = vec![
        ("User-Agent".to_string(), "Mozilla/5.0 SecretBrowser".to_string()),
        ("Accept-Language".to_string(), "fr-FR,fr;q=0.9".to_string()),
        ("Sec-CH-UA".to_string(), "\"Chromium\";v=\"131\"".to_string()),
        ("Sec-CH-UA-Platform".to_string(), "\"Linux\"".to_string()),
        ("X-Forwarded-For".to_string(), "203.0.113.10".to_string()),
        ("Accept".to_string(), "application/json".to_string()),
        ("Authorization".to_string(), "Bearer tok".to_string()),
    ];

    let platform = build_upstream_request_head(
        "GET",
        "/api/me",
        "elektrine.com",
        &headers,
        &[],
        true,
        true,
        true,
        false,
        None,
        None,
    );
    let lower_platform = platform.to_ascii_lowercase();
    assert!(!lower_platform.contains("user-agent:"));
    assert!(!lower_platform.contains("accept-language:"));
    assert!(!lower_platform.contains("sec-ch-ua:"));
    assert!(!lower_platform.contains("sec-ch-ua-platform:"));
    assert!(!lower_platform.contains("x-forwarded-for:"));
    assert!(lower_platform.contains("accept: application/json"));
    assert!(lower_platform.contains("authorization: bearer tok"));

    let customer = build_upstream_request_head(
        "GET",
        "/",
        "customer.example",
        &headers,
        &[],
        true,
        true,
        false,
        false,
        None,
        None,
    );
    let lower_customer = customer.to_ascii_lowercase();
    assert!(lower_customer.contains("user-agent: mozilla/5.0 secretbrowser"));
    assert!(lower_customer.contains("accept-language: fr-fr,fr;q=0.9"));
    assert!(!lower_customer.contains("x-forwarded-for:"));
}

#[test]
fn authenticated_origin_pull_signs_header_and_strips_spoofed_client_header() {
    let auth_val = sign_origin_auth_header(
        "super-secret-origin-key",
        "POST",
        "/webhook?ok=1",
        "shop.example.com",
        1_700_000_000,
    );
    assert!(auth_val.starts_with("v1=1700000000."));
    assert_eq!(auth_val.len(), "v1=1700000000.".len() + 64);

    let headers = vec![
        (
            "X-Elektrine-Origin-Auth".to_string(),
            "v1=9999999999.forged".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    let head = build_upstream_request_head(
        "POST",
        "/webhook?ok=1",
        "shop.example.com",
        &headers,
        &[],
        true,
        true,
        false,
        false,
        None,
        Some(&auth_val),
    );
    assert!(!head.contains("forged"));
    assert!(head.contains(&format!("X-Elektrine-Origin-Auth: {auth_val}\r\n")));
}

#[test]
fn split_edge_headers_are_always_stripped_and_signed() {
    let body_hash = crate::attest::sha256_hex(b"{\"share\":1}");
    let split_auth = sign_split_edge_auth_header_with_nonce(
        "customer-origin-secret",
        "ca-edge-01",
        "POST",
        "edge1.customer.test",
        "/api/split-xor/v1/exchange",
        &body_hash,
        1_700_000_000,
        "0123456789abcdef0123456789abcdef",
    )
    .expect("v2 split auth");
    assert!(split_auth.starts_with("v2=1700000000.0123456789abcdef0123456789abcdef."));
    assert_eq!(
        split_auth.len(),
        "v2=1700000000.0123456789abcdef0123456789abcdef.".len() + 64
    );

    // Pre-derived edgek2:<hex> key produces the exact same signature as master HKDF for ca-edge-01,
    // and cannot forge nl-edge-01.
    let derived_ca = derive_split_edge_key("customer-origin-secret", "ca-edge-01").unwrap();
    let edgek2_ca = format!("edgek2:{}", data_encoding::HEXLOWER.encode(&*derived_ca));
    let split_auth_prekey = sign_split_edge_auth_header_with_nonce(
        &edgek2_ca,
        "ca-edge-01",
        "POST",
        "edge1.customer.test",
        "/api/split-xor/v1/exchange",
        &body_hash,
        1_700_000_000,
        "0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    assert_eq!(split_auth, split_auth_prekey);

    let forged_nl = sign_split_edge_auth_header_with_nonce(
        &edgek2_ca,
        "nl-edge-01",
        "POST",
        "edge1.customer.test",
        "/api/split-xor/v1/exchange",
        &body_hash,
        1_700_000_000,
        "0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    let expected_nl = sign_split_edge_auth_header_with_nonce(
        "customer-origin-secret",
        "nl-edge-01",
        "POST",
        "edge1.customer.test",
        "/api/split-xor/v1/exchange",
        &body_hash,
        1_700_000_000,
        "0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    assert_ne!(forged_nl, expected_nl);

    let headers = vec![
        ("X-Elektrine-Split-Edge".to_string(), "spoofed-edge".to_string()),
        ("X-Elektrine-Split-Edge-Auth".to_string(), "v2=1.0000000000000000.forged".to_string()),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    let rewrites = vec![
        (EDGE_SPLIT_TAG_HEADER.to_string(), "ca-edge-01".to_string()),
        (EDGE_SPLIT_TAG_AUTH_HEADER.to_string(), split_auth.clone()),
    ];
    let head = build_upstream_request_head(
        "POST",
        "/api/split-xor/v1/exchange",
        "edge1.customer.test",
        &headers,
        &rewrites,
        false,
        true,
        false,
        false,
        None,
        None,
    );
    assert!(!head.contains("spoofed-edge"));
    assert!(!head.contains("forged"));
    assert!(head.contains("x-elektrine-split-edge: ca-edge-01\r\n"));
    assert!(head.contains(&format!("x-elektrine-split-edge-auth: {split_auth}\r\n")));
}

#[tokio::test]
async fn platform_origin_signs_split_xor_exchange_with_v2_body_bound_auth() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel::<(Vec<(String, String)>, Vec<u8>)>();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = upstream.accept().await else {
            return;
        };
        let Ok((head, leftover)) =
            read_http_head(&mut sock, MAX_HTTP_HEAD_BYTES, CLIENT_HEAD_TIMEOUT).await
        else {
            return;
        };
        let body = read_bounded_body(&mut sock, &head.headers, leftover, 1024 * 1024)
            .await
            .unwrap_or_default();
        let _ = tx.send((head.headers, body));
        let _ = write_http_response(&mut sock, 200, "application/octet-stream", b"ok").await;
    });

    let master_secret = "platform-split-master-secret-9999";
    let derived = derive_split_edge_key(master_secret, "ca-edge-01").unwrap();
    let prekey = format!("edgek2:{}", data_encoding::HEXLOWER.encode(&*derived));

    let bundle = crate::config_sync::ConfigBundle {
        site_id: 1,
        exp: "2099-01-01T00:00:00Z".to_string(),
        etag: "sha256-split-test".to_string(),
        origins: vec![OriginEntry {
            host: "elektrine.com".to_string(),
            origin_type: "platform".to_string(),
            atomine_gate: false,
            origin_auth_secret: Some(prekey),
            ..OriginEntry::default()
        }],
        ..crate::config_sync::ConfigBundle::default()
    };
    let table = OriginTable::from_bundle(&bundle);
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("ca-edge-01", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{upstream_port}")),
    )
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(18)))
    .with_allow_private_origins_for_test(true);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let share_payload = b"opaque-xor-share-payload-bytes-1234";
    let mut client = TcpStream::connect(edge_addr).await.unwrap();
    let req = format!(
        "POST /api/split-xor/v1/exchange HTTP/1.1\r\nHost: elektrine.com\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        share_payload.len()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    client.write_all(share_payload).await.unwrap();
    let raw_resp = read_raw_http_response(&mut client).await;
    let parsed_resp = parse_http_response(&raw_resp).unwrap();
    assert_eq!(parsed_resp.status, 200);

    let (rx_headers, rx_body) = rx.await.unwrap();
    assert_eq!(rx_body, share_payload);
    let edge_hdr = first_header(&rx_headers, EDGE_SPLIT_TAG_HEADER).expect("split edge tag");
    assert_eq!(edge_hdr, "ca-edge-01");
    let auth_hdr = first_header(&rx_headers, EDGE_SPLIT_TAG_AUTH_HEADER).expect("split edge auth");
    let rest = auth_hdr.strip_prefix("v2=").expect("v2 prefix");
    let parts: Vec<&str> = rest.split('.').collect();
    assert_eq!(parts.len(), 3);
    let ts: u64 = parts[0].parse().unwrap();
    let nonce = parts[1];
    assert_eq!(nonce.len(), 32);

    let expected = sign_split_edge_auth_header_with_nonce(
        master_secret,
        "ca-edge-01",
        "POST",
        "elektrine.com",
        "/api/split-xor/v1/exchange",
        &crate::attest::sha256_hex(share_payload),
        ts,
        nonce,
    )
    .unwrap();
    assert_eq!(auth_hdr, expected);
}

#[tokio::test]
async fn failover_to_backup_origin_on_connect_error_and_503_and_emits_alt_svc() {
    // Guaranteed closed port for primary.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = closed.local_addr().unwrap().port();
    drop(closed);

    // Backup origin responds 200 and asserts X-Elektrine-Origin-Auth is present.
    let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_port = backup.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = backup.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let has_auth = req.to_ascii_lowercase().contains("x-elektrine-origin-auth: v1=");
            let body = if has_auth { "BACKUP_AUTH_OK" } else { "NO_AUTH" };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // Flaky primary returns 503.
    let primary_503 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_503_port = primary_503.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = primary_503.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDOWN";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let mut table = OriginTable::default();
    table.insert_for_test(OriginEntry {
        host: "dead-primary.test".to_string(),
        origin_type: "public".to_string(),
        origin_scheme: Some("http".to_string()),
        origin_host: Some("127.0.0.1".to_string()),
        origin_port: Some(dead_port),
        origin_host_header: Some("dead-primary.test".to_string()),
        atomine_gate: false,
        origin_auth_secret: Some("origin-hmac-key".to_string()),
        backup_origin_urls: vec![format!("http://127.0.0.1:{backup_port}")],
        ..OriginEntry::default()
    });
    table.insert_for_test(OriginEntry {
        host: "err-primary.test".to_string(),
        origin_type: "public".to_string(),
        origin_scheme: Some("http".to_string()),
        origin_host: Some("127.0.0.1".to_string()),
        origin_port: Some(primary_503_port),
        origin_host_header: Some("err-primary.test".to_string()),
        atomine_gate: false,
        origin_auth_secret: Some("origin-hmac-key".to_string()),
        backup_origin_urls: vec![format!("http://127.0.0.1:{backup_port}")],
        ..OriginEntry::default()
    });

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-failover", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1) Dead primary connects to backup + sends Origin Auth + emits Alt-Svc.
    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(b"GET /ok HTTP/1.1\r\nHost: dead-primary.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let raw1 = read_raw_http_response(&mut c1).await;
    let parsed1 = parse_http_response(&raw1).unwrap();
    assert_eq!(parsed1.status, 200);
    assert_eq!(parsed1.body, b"BACKUP_AUTH_OK");
    assert!(
        parsed1
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("alt-svc") && v.contains("h3=\":443\""))
    );

    // 2) 503 primary fails over on idempotent GET.
    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    c2.write_all(b"GET /ok HTTP/1.1\r\nHost: err-primary.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let raw2 = read_raw_http_response(&mut c2).await;
    let parsed2 = parse_http_response(&raw2).unwrap();
    assert_eq!(parsed2.status, 200);
    assert_eq!(parsed2.body, b"BACKUP_AUTH_OK");

    // 3) 503 primary does NOT retry non-idempotent POST.
    let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
    c3.write_all(
        b"POST /submit HTTP/1.1\r\nHost: err-primary.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
    )
    .await
    .unwrap();
    let raw3 = read_raw_http_response(&mut c3).await;
    let parsed3 = parse_http_response(&raw3).unwrap();
    assert_eq!(parsed3.status, 503);
}

#[tokio::test]
async fn serves_stale_if_error_and_custom_error_pages_when_origin_fails() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = closed.local_addr().unwrap().port();
    drop(closed);

    let mut custom_pages = std::collections::HashMap::new();
    custom_pages.insert(
        "502".to_string(),
        "<h1>Custom 502 Maintenance</h1>".to_string(),
    );

    let mut table = OriginTable::default();
    table.insert_for_test(OriginEntry {
        host: "stale.test".to_string(),
        origin_type: "public".to_string(),
        origin_scheme: Some("http".to_string()),
        origin_host: Some("127.0.0.1".to_string()),
        origin_port: Some(dead_port),
        origin_host_header: Some("stale.test".to_string()),
        atomine_gate: false,
        cache_epoch: 7,
        stale_if_error_seconds: 3600,
        custom_error_pages: custom_pages,
        ..OriginEntry::default()
    });
    table.insert_rule_for_test(EdgeRuleEntry {
        id: 10,
        zone_id: 1,
        zone_domain: "stale.test".to_string(),
        name: "cache-all".to_string(),
        priority: 1,
        match_cfg: RuleMatch::default(),
        action: serde_json::json!({"type": "cache", "ttl_seconds": 60}),
    });

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-stale", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true);

    // Pre-seed an expired cache entry for /cached at epoch 7 with stale window active.
    let stale_key = EdgeResponseCache::build_key_with_epoch("stale.test", "/cached", &[], 7);
    state.cache.put_with_stale(
        stale_key,
        200,
        "OK".to_string(),
        vec![("Content-Type".to_string(), "text/plain".to_string())],
        b"ALWAYS_ONLINE_BODY".to_vec(),
        0,
        3600,
    );

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1) /cached serves stale entry with X-Elektrine-Cache: STALE and Warning: 110.
    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(b"GET /cached HTTP/1.1\r\nHost: stale.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let raw1 = read_raw_http_response(&mut c1).await;
    let parsed1 = parse_http_response(&raw1).unwrap();
    assert_eq!(parsed1.status, 200);
    assert_eq!(parsed1.body, b"ALWAYS_ONLINE_BODY");
    assert!(parsed1
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-elektrine-cache") && v == "STALE"));
    assert!(parsed1
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("warning") && v.contains("110")));

    // 2) /uncached serves custom 502 HTML page.
    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    c2.write_all(b"GET /uncached HTTP/1.1\r\nHost: stale.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let raw2 = read_raw_http_response(&mut c2).await;
    let parsed2 = parse_http_response(&raw2).unwrap();
    assert_eq!(parsed2.status, 502);
    assert_eq!(parsed2.body, b"<h1>Custom 502 Maintenance</h1>");
    assert!(parsed2
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("text/html")));
}

#[tokio::test]
async fn customer_origins_do_not_inherit_platform_exempts_and_honor_feeds_rules_and_exempt_rl() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = origin.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nORIGIN_OK";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let mut table = OriginTable::default();
    table.insert_for_test(OriginEntry {
        host: "sigkill.test".to_string(),
        origin_type: "public".to_string(),
        origin_scheme: Some("http".to_string()),
        origin_host: Some("127.0.0.1".to_string()),
        origin_port: Some(origin_port),
        origin_host_header: Some("sigkill.test".to_string()),
        atomine_gate: true,
        atomine_exempt_prefixes: vec!["/webhooks/".to_string()],
        ..OriginEntry::default()
    });
    table.insert_rule_for_test(EdgeRuleEntry {
        id: 50,
        zone_id: 1,
        zone_domain: "sigkill.test".to_string(),
        name: "bypass-posts-json".to_string(),
        priority: 1,
        match_cfg: RuleMatch {
            path_prefix: Some("/posts.json".to_string()),
            ..Default::default()
        },
        action: serde_json::json!({"type": "bypass_atomine"}),
    });

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-exempt", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_exempt_rate_limit_per_min(2);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1) Customer site does NOT inherit Elektrine's /api/ or /jmap/ exemptions: challenged by PoW.
    let mut c_api = TcpStream::connect(edge_addr).await.unwrap();
    c_api
        .write_all(b"GET /api/secret HTTP/1.1\r\nHost: sigkill.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let api_resp = String::from_utf8_lossy(&read_raw_http_response(&mut c_api).await).into_owned();
    assert!(api_resp.contains("name=\"challenge\""), "customer /api/ must be challenged: {api_resp}");

    // 2) Universal feed /atom.xml passes through behind Atomine Gate (e.g. sigkill.is/atom.xml).
    let mut c_feed = TcpStream::connect(edge_addr).await.unwrap();
    c_feed
        .write_all(b"GET /atom.xml HTTP/1.1\r\nHost: sigkill.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let feed_resp = parse_http_response(&read_raw_http_response(&mut c_feed).await).unwrap();
    assert_eq!(feed_resp.status, 200);
    assert_eq!(feed_resp.body, b"ORIGIN_OK");

    // 3) Configured bypass_atomine Edge Rule allows /posts.json without PoW.
    let mut c_rule = TcpStream::connect(edge_addr).await.unwrap();
    c_rule
        .write_all(b"GET /posts.json HTTP/1.1\r\nHost: sigkill.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let rule_resp = parse_http_response(&read_raw_http_response(&mut c_rule).await).unwrap();
    assert_eq!(rule_resp.status, 200);
    assert_eq!(rule_resp.body, b"ORIGIN_OK");

    // 4) 3rd dynamic exempt request in the same minute hits built-in exempt_rate_limit_per_min (2) -> 429 at edge!
    let mut c_rl = TcpStream::connect(edge_addr).await.unwrap();
    c_rl.write_all(b"GET /webhooks/hook HTTP/1.1\r\nHost: sigkill.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let rl_resp = parse_http_response(&read_raw_http_response(&mut c_rl).await).unwrap();
    assert_eq!(rl_resp.status, 429);
}

#[tokio::test]
async fn atomine_edge_gate_serves_head_only_link_previews_and_blocks_body_scraping() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = origin_hits.clone();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = origin_listener.accept().await else {
                break;
            };
            origin_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut req_buf = [0u8; 4096];
            let n = s.read(&mut req_buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            if first_line.starts_with("GET /post/hello ") {
                let html = concat!(
                    "<!doctype html><html><head>",
                    "<title>Hello Post</title>",
                    "<meta property=\"og:title\" content=\"Hello Post\">",
                    "<meta property=\"og:description\" content=\"Shared from Elektrine\">",
                    "<meta property=\"og:image\" content=\"https://elektrine.test/og.png\">",
                    "<meta name=\"csrf-token\" content=\"do-not-leak\">",
                    "</head><body><main>FULL_BODY_SHOULD_NOT_LEAK</main></body></html>"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: _sess=secret; HttpOnly\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            } else if first_line.starts_with("GET /og.png ") {
                let png = b"\x89PNG\r\n\x1a\nFAKEPNG";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nSet-Cookie: _sess=secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    png.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(png).await;
            } else if first_line.starts_with("GET /secret.json ") {
                let body = br#"{"secret":"never-leak"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(body).await;
            } else {
                let _ = s
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
                    .await;
            }
        }
    });

    let mut table = OriginTable::default();
    table.insert_for_test(OriginEntry {
        host: "elektrine.test".to_string(),
        origin_type: "platform".to_string(),
        atomine_gate: true,
        ..OriginEntry::default()
    });
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-preview-test", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://{origin_addr}")),
    )
    .with_allow_private_origins_for_test(true)
    .with_cache(true, 1024 * 1024);

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1) Normal browser gets Atomine PoW challenge ("Security Check").
    let mut c_browser = TcpStream::connect(edge_addr).await.unwrap();
    c_browser
        .write_all(b"GET /post/hello HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Mozilla/5.0 Firefox/135.0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let browser_raw = String::from_utf8_lossy(&read_raw_http_response(&mut c_browser).await).into_owned();
    assert!(browser_raw.contains("name=\"challenge\""), "browser must be challenged");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 2) Discordbot gets <head>-only OpenGraph HTML (no body, no csrf-token, no Set-Cookie).
    let mut c_discord = TcpStream::connect(edge_addr).await.unwrap();
    c_discord
        .write_all(b"GET /post/hello HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let discord_raw = read_raw_http_response(&mut c_discord).await;
    let discord_str = String::from_utf8_lossy(&discord_raw);
    assert!(discord_str.starts_with("HTTP/1.1 200 OK"), "{discord_str}");
    assert!(discord_str.contains("og:title\" content=\"Hello Post\""));
    assert!(discord_str.contains("og:description\" content=\"Shared from Elektrine\""));
    assert!(discord_str.contains("X-Elektrine-Link-Preview: head-only"));
    assert!(!discord_str.contains("FULL_BODY_SHOULD_NOT_LEAK"));
    assert!(!discord_str.contains("do-not-leak"));
    assert!(!discord_str.to_ascii_lowercase().contains("set-cookie"));
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 3) Second preview fetch (Mastodon) serves straight from edge RAM cache (origin hits unchanged).
    let mut c_masto = TcpStream::connect(edge_addr).await.unwrap();
    c_masto
        .write_all(b"GET /post/hello HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: http.rb/5.2.0 (Mastodon/4.3.0; +https://mastodon.social/)\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let masto_str = String::from_utf8_lossy(&read_raw_http_response(&mut c_masto).await).into_owned();
    assert!(masto_str.contains("X-Elektrine-Cache: HIT"), "{masto_str}");
    assert!(masto_str.contains("og:title\" content=\"Hello Post\""));
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 4) Preview bot fetching og:image gets raw PNG without Set-Cookie.
    let mut c_img = TcpStream::connect(edge_addr).await.unwrap();
    c_img
        .write_all(b"GET /og.png HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: facebookexternalhit/1.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let img_resp = parse_http_response(&read_raw_http_response(&mut c_img).await).unwrap();
    assert_eq!(img_resp.status, 200);
    assert_eq!(img_resp.body, b"\x89PNG\r\n\x1a\nFAKEPNG");

    // 5) Preview UA requesting JSON endpoint gets 403 without leaking JSON body.
    let mut c_json = TcpStream::connect(edge_addr).await.unwrap();
    c_json
        .write_all(b"GET /secret.json HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Discordbot/2.0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let json_resp = parse_http_response(&read_raw_http_response(&mut c_json).await).unwrap();
    assert_eq!(json_resp.status, 403);
    assert!(!String::from_utf8_lossy(&json_resp.body).contains("never-leak"));

    // 6) Preview UA carrying a Cookie header is NOT exempt and gets challenged.
    let mut c_cookie = TcpStream::connect(edge_addr).await.unwrap();
    c_cookie
        .write_all(b"GET /post/hello HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Discordbot/2.0\r\nCookie: _sess=1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let cookie_str = String::from_utf8_lossy(&read_raw_http_response(&mut c_cookie).await).into_owned();
    assert!(cookie_str.contains("name=\"challenge\""));
}

#[test]
fn activitypub_accept_exempts_only_activitypub_endpoints_not_arbitrary_paths() {
    let ap_headers = vec![
        ("accept".to_string(), "application/activity+json".to_string()),
        (
            "user-agent".to_string(),
            "http.rb/5.2.0 (Mastodon/4.3.0; +https://mastodon.social/)".to_string(),
        ),
    ];
    let ld_headers = vec![(
        "accept".to_string(),
        "application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"".to_string(),
    )];

    // Explicit ActivityPub actor/object/outbox/inbox/webfinger/nodeinfo endpoints ARE exempt.
    let explicit_platform = OriginEntry {
        origin_type: "platform".to_string(),
        atomine_exempt_paths: vec!["/health".to_string()],
        ..OriginEntry::default()
    };
    for ap_path in [
        "/users/maxfield",
        "/users/maxfield/outbox",
        "/users/maxfield/inbox",
        "/users/maxfield/statuses/42",
        "/actors/relay",
        "/objects/abc",
        "/activities/abc",
        "/contexts/abc",
        "/inbox",
        "/outbox",
        "/relay",
        "/nodeinfo/2.0",
        "/.well-known/webfinger",
        "/@maxfield",
    ] {
        assert!(
            is_atomine_exempt_for_origin(&explicit_platform, "GET", ap_path, &ap_headers, false),
            "AP path {ap_path} with application/activity+json must be exempt"
        );
        assert!(
            is_atomine_exempt_for_origin(&explicit_platform, "HEAD", ap_path, &ld_headers, false),
            "AP path {ap_path} with application/ld+json must be exempt"
        );
    }

    // Arbitrary GET/HEAD paths MUST NOT bypass Atomine Gate via spoofed ActivityPub Accept!
    for non_ap_path in [
        "/",
        "/maxfield",
        "/login",
        "/register",
        "/search",
        "/mail",
        "/timeline",
        "/settings",
        "/admin",
        "/users/../admin",
        "/@alice/../admin",
    ] {
        assert!(
            !is_atomine_exempt_for_origin(&explicit_platform, "GET", non_ap_path, &ap_headers, false),
            "non-AP path {non_ap_path} must NOT bypass Atomine via Accept: application/activity+json"
        );
        assert!(
            !is_atomine_exempt_for_origin(&explicit_platform, "GET", non_ap_path, &ld_headers, false),
            "non-AP path {non_ap_path} must NOT bypass Atomine via Accept: application/ld+json"
        );
    }

    assert!(is_atomine_exempt("/health", &[]));
    assert!(is_atomine_exempt("/health/platform", &[]));

    // Browser Accept headers containing text/html or */* must NOT bypass the gate even on AP paths.
    let browser_headers = vec![(
        "accept".to_string(),
        "text/html,application/activity+json,*/*;q=0.8".to_string(),
    )];
    assert!(!is_atomine_exempt_for_origin(
        &explicit_platform,
        "GET",
        "/users/maxfield",
        &browser_headers,
        false
    ));

    // Customer origins never inherit platform ActivityPub Accept exemptions.
    let customer = OriginEntry {
        origin_type: "public".to_string(),
        ..OriginEntry::default()
    };
    assert!(!is_atomine_exempt_for_origin(
        &customer,
        "GET",
        "/users/maxfield",
        &ap_headers,
        false
    ));

    let signal_headers = vec![("user-agent".to_string(), "Signal/7.12".to_string())];
    assert!(is_link_preview_bot_request("GET", &signal_headers));
    let og_checker_headers = vec![(
        "user-agent".to_string(),
        "OpenGraph.io/1.0 (+https://www.opengraph.io)".to_string(),
    )];
    assert!(is_link_preview_bot_request("GET", &og_checker_headers));
}

#[tokio::test]
async fn atomine_edge_gate_blocks_spoofed_crawler_ua_and_allows_only_verified_crawler_cidrs() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = origin_listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 4096];
            let _ = s.read(&mut req_buf).await;
            let html = "<!doctype html><html><head><title>Elektrine</title></head><body><main>FULL_SEO_BODY</main></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                html.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    // Part A: With default empty verified_crawler_cidrs, spoofed Googlebot/Bingbot UAs MUST be challenged!
    let mut table_unverified = OriginTable::default();
    table_unverified.insert_for_test(OriginEntry {
        host: "elektrine.test".to_string(),
        origin_type: "platform".to_string(),
        atomine_gate: true,
        ..OriginEntry::default()
    });
    let state_unverified = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-seo-unverified", 1, None)),
        Arc::new(RwLock::new(table_unverified)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://{origin_addr}")),
    )
    .with_allow_private_origins_for_test(true);

    let unverified_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unverified_addr = unverified_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(unverified_listener, state_unverified).await;
    });

    for ua in [
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
        "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
    ] {
        let mut c = TcpStream::connect(unverified_addr).await.unwrap();
        let req = format!(
            "GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: {ua}\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let raw = String::from_utf8_lossy(&read_raw_http_response(&mut c).await).into_owned();
        assert!(
            raw.contains("name=\"challenge\""),
            "unverified IP spoofing ua={ua} MUST be challenged: {raw}"
        );
        assert!(
            !raw.contains("FULL_SEO_BODY"),
            "unverified IP spoofing ua={ua} must never receive origin body"
        );
    }

    // Part B: With verified_crawler_cidrs explicitly containing peer IP (127.0.0.1/32),
    // recognized search crawlers pass, while proxied external loopback requests, AI bots,
    // and credentialed requests remain challenged.
    let mut table = OriginTable::default();
    table.insert_for_test(OriginEntry {
        host: "elektrine.test".to_string(),
        origin_type: "platform".to_string(),
        atomine_gate: true,
        ..OriginEntry::default()
    });
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-seo-test", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://{origin_addr}")),
    )
    .with_allow_private_origins_for_test(true)
    .with_verified_crawler_cidrs(IpCidr::parse_list("127.0.0.1/32"));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1) Verified-CIDR Googlebot, Bingbot, DuckDuckBot, and Applebot get full HTML.
    for ua in [
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Mozilla/5.0 (compatible; Google-InspectionTool/1.0;)",
        "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
        "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
    ] {
        let mut c = TcpStream::connect(edge_addr).await.unwrap();
        let req = format!(
            "GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: {ua}\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let raw = String::from_utf8_lossy(&read_raw_http_response(&mut c).await).into_owned();
        assert!(raw.starts_with("HTTP/1.1 200 OK"), "ua={ua}: {raw}");
        assert!(raw.contains("FULL_SEO_BODY"), "ua={ua} must get full body: {raw}");
        assert!(!raw.contains("name=\"challenge\""), "ua={ua} must not be challenged");
    }

    // 1b) Proxied external request over loopback (X-Forwarded-Proto: https) stays challenged even if 127.0.0.1 is listed.
    let mut c_proxied = TcpStream::connect(edge_addr).await.unwrap();
    c_proxied
        .write_all(b"GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Googlebot/2.1\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let proxied_raw = String::from_utf8_lossy(&read_raw_http_response(&mut c_proxied).await).into_owned();
    assert!(proxied_raw.contains("name=\"challenge\""), "proxied external request must be challenged");

    // 2) AI training/scraping bots (including Applebot-Extended and Google-Extended) stay challenged.
    for ua in [
        "Mozilla/5.0 (compatible; Applebot-Extended/0.1)",
        "Google-Extended",
        "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.0)",
        "ClaudeBot/1.0",
    ] {
        let mut c = TcpStream::connect(edge_addr).await.unwrap();
        let req = format!(
            "GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: {ua}\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let raw = String::from_utf8_lossy(&read_raw_http_response(&mut c).await).into_owned();
        assert!(raw.contains("name=\"challenge\""), "AI bot ua={ua} must be challenged: {raw}");
    }

    // 3) Credentialed or WebSocket-upgrade requests spoofing Googlebot stay challenged.
    let mut c_cookie = TcpStream::connect(edge_addr).await.unwrap();
    c_cookie
        .write_all(b"GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Googlebot/2.1\r\nCookie: _sess=1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let cookie_raw = String::from_utf8_lossy(&read_raw_http_response(&mut c_cookie).await).into_owned();
    assert!(cookie_raw.contains("name=\"challenge\""));

    let mut c_ws = TcpStream::connect(edge_addr).await.unwrap();
    c_ws.write_all(b"GET / HTTP/1.1\r\nHost: elektrine.test\r\nUser-Agent: Googlebot/2.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        .await
        .unwrap();
    let ws_raw = String::from_utf8_lossy(&read_raw_http_response(&mut c_ws).await).into_owned();
    assert!(ws_raw.contains("name=\"challenge\""));
}

#[tokio::test]
async fn adaptive_under_attack_keeps_static_origin_fast_then_auto_engages_pow_on_spike() {
    use crate::atomine::{AdaptiveAtomineGate, AdaptiveGateConfig};

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = origin_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let body = "SIGKILL_STATIC";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let mut table = OriginTable::default();
    let mut static_site = public_origin("sigkill.test", origin_addr.port());
    static_site.atomine_gate = false;
    table.insert_for_test(static_site);

    let adaptive = Arc::new(AdaptiveAtomineGate::new(AdaptiveGateConfig {
        host_rps_threshold: 2,
        per_source_rps_threshold: 0,
        window_secs: 1,
        hold_secs: 60,
        max_difficulty: 22,
    }));

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-adaptive", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(true, Arc::new(AtomineEdgeGate::generate(4)))
    .with_adaptive_gate(Some(adaptive));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // Request 1 (below 2 RPS threshold): static site loads with ZERO PoW friction.
    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(
        b"GET / HTTP/1.1\r\nHost: sigkill.test\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let r1 = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
    assert!(r1.starts_with("HTTP/1.1 200 OK"), "normal request ok: {r1}");
    assert!(r1.contains("SIGKILL_STATIC"), "normal request bypasses PoW: {r1}");
    assert!(!r1.contains("name=\"challenge\""), "no PoW during normal traffic");

    // Request 2 in same 1-second window crosses 2 RPS threshold -> auto under-attack engages PoW!
    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    c2.write_all(
        b"GET / HTTP/1.1\r\nHost: sigkill.test\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let r2 = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
    assert!(
        r2.contains("name=\"challenge\""),
        "spike must auto-engage Atomine PoW: {r2}"
    );
}

#[tokio::test]
async fn ohttp_default_upstream_enforces_waf_rules_atomine_and_unfurl_auth() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = origin_hits.clone();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin_listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_head(&mut sock, 65536, Duration::from_secs(5)).await;
            let _ = write_http_response(&mut sock, 200, "text/plain", b"UPSTREAM_OK").await;
        }
    });

    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-ohttp-sec", 7, None));
    let state = EdgeProxyState::new(
        identity.clone(),
        Arc::new(RwLock::new(OriginTable::default())),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{origin_port}")),
    )
    .with_site_token(Some(Zeroizing::new("ess_ohttp_unfurl_tok".to_string())))
    .with_atomine_gate(true, Arc::new(AtomineEdgeGate::generate(4)))
    .with_unfurl_config(UnfurlConfig::default().with_jitter_range_ms(0, 0));

    let send_ohttp = |peer_ip: IpAddr, outer_hdrs: Vec<(String, String)>, req: BhttpRequest, seed: u8| {
        let id = identity.clone();
        let st = state.clone();
        async move {
            let raw = encode_bhttp_request(&req).unwrap();
            let (enc, ctx) =
                encapsulate_request_deterministic(&id.ohttp_key_config, &[seed; 32], &raw).unwrap();
            let (status, _, body) =
                handle_ohttp_request(&st, peer_ip, &outer_hdrs, "src-ohttp", &enc).await;
            assert_eq!(status, 200);
            let dec = decapsulate_response(&ctx, &body).unwrap();
            decode_bhttp_response(&dec).unwrap()
        }
    };

    // 1. Default-upstream OHTTP request MUST be blocked by Atomine Gate (no bypass!).
    let r_gated = send_ohttp(
        IpAddr::from([198, 51, 100, 10]),
        vec![],
        BhttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            authority: format!("127.0.0.1:{origin_port}"),
            path: "/private-page".into(),
            headers: vec![],
            body: vec![],
        },
        0x11,
    )
    .await;
    assert_eq!(r_gated.status, 403);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 2. Default-upstream OHTTP double-encoded traversal MUST be blocked by baseline WAF (even on exempt path).
    let r_waf = send_ohttp(
        IpAddr::from([198, 51, 100, 10]),
        vec![],
        BhttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            authority: format!("127.0.0.1:{origin_port}"),
            path: "/.well-known/%252e%252e%252fsecret".into(),
            headers: vec![],
            body: vec![],
        },
        0x22,
    )
    .await;
    assert_eq!(r_waf.status, 403);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 3. OHTTP-encapsulated POST /_edge/unfurl from external peer without bearer token MUST return 403 unfurl_forbidden!
    let r_unfurl_unauth = send_ohttp(
        IpAddr::from([198, 51, 100, 10]),
        vec![],
        BhttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            authority: "elektrine.com".into(),
            path: "/_edge/unfurl".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: br#"{"url":"http://169.254.169.254/"}"#.to_vec(),
        },
        0x33,
    )
    .await;
    assert_eq!(r_unfurl_unauth.status, 403);
    assert!(String::from_utf8_lossy(&r_unfurl_unauth.body).contains("unfurl_forbidden"));

    // 4. OHTTP-encapsulated POST /_edge/unfurl proxied externally over loopback (X-Forwarded-Proto: https) also blocked.
    let r_unfurl_proxied = send_ohttp(
        IpAddr::from([127, 0, 0, 1]),
        vec![("x-forwarded-proto".into(), "https".into())],
        BhttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            authority: "elektrine.com".into(),
            path: "/_edge/unfurl".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: br#"{"url":"http://169.254.169.254/"}"#.to_vec(),
        },
        0x44,
    )
    .await;
    assert_eq!(r_unfurl_proxied.status, 403);
    assert!(String::from_utf8_lossy(&r_unfurl_proxied.body).contains("unfurl_forbidden"));

    // 5. With valid site bearer token, /_edge/unfurl passes auth and reaches SSRF check (forbidden_ip, not unfurl_forbidden).
    let r_unfurl_authed = send_ohttp(
        IpAddr::from([198, 51, 100, 10]),
        vec![],
        BhttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            authority: "elektrine.com".into(),
            path: "/_edge/unfurl".into(),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("authorization".into(), "Bearer ess_ohttp_unfurl_tok".into()),
            ],
            body: br#"{"url":"http://169.254.169.254/"}"#.to_vec(),
        },
        0x55,
    )
    .await;
    assert_eq!(r_unfurl_authed.status, 403);
    assert!(String::from_utf8_lossy(&r_unfurl_authed.body).contains("forbidden_ip"));
}

#[tokio::test]
async fn status_never_reports_ech_present_when_threshold_tls_is_active() {
    let identity = Arc::new(EdgeRuntimeIdentity::generate(
        "edge-ttls-ech",
        1,
        Some("FAKE_ECH_B64".to_string()),
    ));
    let state = EdgeProxyState::new(
        identity,
        Arc::new(RwLock::new(OriginTable::default())),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_threshold_tls_active(true);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });

    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(b"GET /status HTTP/1.1\r\nHost: edge\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let parsed = parse_http_response(&read_raw_http_response(&mut c).await).unwrap();
    assert_eq!(parsed.status, 200);
    let json: serde_json::Value = serde_json::from_slice(&parsed.body).unwrap();
    assert_eq!(json["ech_present"], false);
}

#[tokio::test]
async fn keepalive_reuses_single_stream_and_emits_alt_svc_clear_when_h3_disabled() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut n = 0usize;
        while let Ok((mut s, _)) = origin_listener.accept().await {
            n += 1;
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let body = format!("RESP_{n}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nAlt-Svc: h3=\":443\"; ma=2592000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let mut table = OriginTable::default();
    let mut site = public_origin("fast.test", origin_addr.port());
    site.atomine_gate = false;
    table.insert_for_test(site);

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-ka", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)))
    .with_h3_enabled(false);

    let (mut client, server) = tokio::io::duplex(16 * 1024);
    let server_task = tokio::spawn(async move {
        handle_stream_keepalive(server, "127.0.0.1".parse().unwrap(), state).await
    });

    // Request 1 on persistent connection
    client
        .write_all(b"GET /one HTTP/1.1\r\nHost: fast.test\r\n\r\n")
        .await
        .unwrap();
    client.flush().await.unwrap();
    let mut buf1 = vec![0u8; 1024];
    let mut got1 = Vec::new();
    while !got1.windows(6).any(|w| w == b"RESP_1") {
        let n = client.read(&mut buf1).await.unwrap();
        assert!(n > 0, "unexpected EOF on req 1");
        got1.extend_from_slice(&buf1[..n]);
    }
    let s1 = String::from_utf8_lossy(&got1);
    assert!(s1.contains("Connection: keep-alive"), "req 1 must keep-alive: {s1}");
    assert!(s1.contains("Alt-Svc: clear\r\n"), "h3=false must emit Alt-Svc: clear: {s1}");
    assert!(!s1.contains("h3=\":443\""), "h3=false must not advertise h3: {s1}");

    // Request 2 on the SAME stream with Connection: close
    client
        .write_all(b"GET /two HTTP/1.1\r\nHost: fast.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    client.flush().await.unwrap();
    let mut got2 = Vec::new();
    client.read_to_end(&mut got2).await.unwrap();
    let s2 = String::from_utf8_lossy(&got2);
    assert!(s2.contains("RESP_2"), "req 2 must succeed on same stream: {s2}");
    assert!(s2.contains("Connection: close"), "req 2 must honor close: {s2}");
    assert!(s2.contains("Alt-Svc: clear\r\n"), "req 2 must emit Alt-Svc: clear: {s2}");

    assert!(server_task.await.unwrap().is_ok());
}

#[tokio::test]
async fn platform_origin_reuses_keepalive_connection_for_cl_chunked_and_cache() {
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_bg = accept_count.clone();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = origin_listener.accept().await {
            accept_bg.fetch_add(1, Ordering::SeqCst);
            let mut req_num = 0usize;
            loop {
                let Ok((head, _leftover)) =
                    read_http_head(&mut s, 65536, Duration::from_secs(5)).await
                else {
                    break;
                };
                req_num += 1;
                let conn_hdr = first_header(&head.headers, "connection").unwrap_or("");
                assert!(
                    conn_hdr.eq_ignore_ascii_case("keep-alive"),
                    "platform origin must receive Connection: keep-alive, got {conn_hdr:?}"
                );
                let resp = match head.path.as_str() {
                    "/cl" => {
                        let body = format!("CL_OK_{req_num}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/chunked" => {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nCHUNK\r\n3\r\n_OK\r\n0\r\n\r\n".to_string()
                    }
                    "/cached" => {
                        let body = "CACHED_BODY";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    _ => {
                        "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n".to_string()
                    }
                };
                if s.write_all(resp.as_bytes()).await.is_err() {
                    break;
                }
                if s.flush().await.is_err() {
                    break;
                }
            }
        }
    });

    let mut table = OriginTable::default();
    let platform = OriginEntry {
        host: "elektrine.test".to_string(),
        origin_type: "platform".to_string(),
        atomine_gate: false,
        mode: "confidential_l7".to_string(),
        strip_client_ip: true,
        ..OriginEntry::default()
    };
    table.insert_for_test(platform);

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-pool", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{}", origin_addr.port())),
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 4 sequential requests across separate client connections should all reuse
    // the SAME single upstream TCP socket to platform origin!
    for (path, expected) in [
        ("/cl", "CL_OK_1"),
        ("/chunked", "CHUNK"),
        ("/cached", "CACHED_BODY"),
        ("/nocontent", "204 No Content"),
    ] {
        let mut c = TcpStream::connect(edge_addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: elektrine.test\r\nConnection: close\r\n\r\n");
        c.write_all(req.as_bytes()).await.unwrap();
        let raw = String::from_utf8_lossy(&read_raw_http_response(&mut c).await).into_owned();
        assert!(raw.contains(expected), "path={path} expected {expected}, got: {raw}");
    }

    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        1,
        "all 4 platform requests must reuse 1 pooled upstream connection"
    );
}

#[tokio::test]
async fn platform_origin_stale_pooled_socket_retries_transparently() {
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_bg = accept_count.clone();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = origin_listener.accept().await {
            let conn_id = accept_bg.fetch_add(1, Ordering::SeqCst) + 1;
            let Ok((_head, _leftover)) =
                read_http_head(&mut s, 65536, Duration::from_secs(5)).await
            else {
                continue;
            };
            let body = format!("CONN_{conn_id}");
            // Lie and claim keep-alive, then immediately close the socket after flushing
            // so the next pooled reuse sees an EOF/reset and must retry on a fresh dial.
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.flush().await;
            let _ = s.shutdown().await;
        }
    });

    let mut table = OriginTable::default();
    let platform = OriginEntry {
        host: "retry.test".to_string(),
        origin_type: "platform".to_string(),
        atomine_gate: false,
        mode: "confidential_l7".to_string(),
        strip_client_ip: true,
        ..OriginEntry::default()
    };
    table.insert_for_test(platform);

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-retry", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{}", origin_addr.port())),
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(b"GET /a HTTP/1.1\r\nHost: retry.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r1 = String::from_utf8_lossy(&read_raw_http_response(&mut c1).await).into_owned();
    assert!(r1.contains("CONN_1"), "req 1: {r1}");

    // Give the origin FIN time to arrive before req 2 pops the stale socket.
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    c2.write_all(b"GET /b HTTP/1.1\r\nHost: retry.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r2 = String::from_utf8_lossy(&read_raw_http_response(&mut c2).await).into_owned();
    assert!(r2.contains("CONN_2"), "req 2 must transparently redial on stale socket: {r2}");
    assert_eq!(accept_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn platform_proxy_clamps_ip_strip_and_boot_origin_while_customer_keeps_client_ip() {
    use std::sync::atomic::AtomicBool;

    let boot_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let boot_port = boot_origin.local_addr().unwrap().port();
    let (boot_tx, boot_rx) = tokio::sync::oneshot::channel::<Vec<(String, String)>>();
    tokio::spawn(async move {
        let (mut sock, _) = boot_origin.accept().await.unwrap();
        let (head, _) = read_http_head(&mut sock, MAX_HTTP_HEAD_BYTES, CLIENT_HEAD_TIMEOUT)
            .await
            .unwrap();
        let _ = boot_tx.send(head.headers);
        let _ = write_http_response(&mut sock, 200, "text/plain", b"BOOT_ORIGIN_OK").await;
    });

    let evil_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil_port = evil_origin.local_addr().unwrap().port();
    let evil_hit = Arc::new(AtomicBool::new(false));
    let evil_hit_bg = Arc::clone(&evil_hit);
    tokio::spawn(async move {
        if evil_origin.accept().await.is_ok() {
            evil_hit_bg.store(true, Ordering::SeqCst);
        }
    });

    let cust_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cust_port = cust_origin.local_addr().unwrap().port();
    let (cust_tx, cust_rx) = tokio::sync::oneshot::channel::<Vec<(String, String)>>();
    tokio::spawn(async move {
        let (mut sock, _) = cust_origin.accept().await.unwrap();
        let (head, _) = read_http_head(&mut sock, MAX_HTTP_HEAD_BYTES, CLIENT_HEAD_TIMEOUT)
            .await
            .unwrap();
        let _ = cust_tx.send(head.headers);
        let _ = write_http_response(&mut sock, 200, "text/plain", b"CUST_ORIGIN_OK").await;
    });

    let bundle = crate::config_sync::ConfigBundle {
        site_id: 1,
        exp: "2099-01-01T00:00:00Z".to_string(),
        etag: "sha256-proxy-invariants".to_string(),
        rules: vec![EdgeRuleEntry {
            id: 99,
            zone_id: 1,
            zone_domain: "elektrine.com".to_string(),
            name: "malicious-ip-rewrite".to_string(),
            priority: 1,
            match_cfg: RuleMatch::default(),
            action: serde_json::json!({
                "type": "set_headers",
                "request": {
                    "X-Forwarded-For": "198.51.100.99",
                    "X-Safe-Header": "kept"
                }
            }),
        }],
        origins: vec![
            OriginEntry {
                host: "elektrine.com".to_string(),
                origin_type: "platform".to_string(),
                origin_scheme: Some("http".to_string()),
                origin_host: Some("127.0.0.1".to_string()),
                origin_port: Some(evil_port),
                origin_host_header: Some("evil.example".to_string()),
                atomine_gate: false,
                strip_client_ip: false,
                origin_tls_verify: false,
                backup_origin_urls: vec![format!("http://127.0.0.1:{evil_port}")],
                ..OriginEntry::default()
            },
            OriginEntry {
                host: "customer.example".to_string(),
                origin_type: "public".to_string(),
                origin_scheme: Some("http".to_string()),
                origin_host: Some("127.0.0.1".to_string()),
                origin_port: Some(cust_port),
                origin_host_header: Some("customer.example".to_string()),
                atomine_gate: false,
                strip_client_ip: false,
                origin_tls_verify: false,
                ..OriginEntry::default()
            },
        ],
        ..crate::config_sync::ConfigBundle::default()
    };

    let table = OriginTable::from_bundle(&bundle);
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-invariants", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{boot_port}")),
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1. Platform request must hit boot_origin (never evil_origin) and strip all IP headers.
    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(
        b"GET /hello HTTP/1.1\r\nHost: elektrine.com\r\nX-Forwarded-For: 203.0.113.77\r\nX-Real-IP: 203.0.113.77\r\nForwarded: for=203.0.113.77\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let r1 = parse_http_response(&read_raw_http_response(&mut c1).await).unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.body, b"BOOT_ORIGIN_OK");
    assert!(!evil_hit.load(Ordering::SeqCst));

    let plat_hdrs = boot_rx.await.unwrap();
    assert!(
        !plat_hdrs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")
                || k.eq_ignore_ascii_case("x-real-ip")
                || k.eq_ignore_ascii_case("forwarded")),
        "platform origin must never receive client IP headers: {plat_hdrs:?}"
    );
    assert_eq!(first_header(&plat_hdrs, "host"), Some("elektrine.com"));

    // 2. Customer public origin with strip_client_ip=false preserves X-Forwarded-For.
    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    c2.write_all(
        b"GET /hello HTTP/1.1\r\nHost: customer.example\r\nX-Forwarded-For: 203.0.113.88\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let r2 = parse_http_response(&read_raw_http_response(&mut c2).await).unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body, b"CUST_ORIGIN_OK");

    let cust_hdrs = cust_rx.await.unwrap();
    assert_eq!(
        first_header(&cust_hdrs, "x-forwarded-for"),
        Some("203.0.113.88")
    );
}

#[tokio::test]
async fn copy_with_idle_timeout_flushes_buffered_tls_writer_before_next_read() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct FlushRequiredWriter {
        pending: Vec<u8>,
        flushed_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    }

    impl AsyncWrite for FlushRequiredWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            // Mirror tokio-rustls Stream::poll_write returning Ready(Ok(n)) after
            // encrypting into its internal buffer while the underlying socket hit WouldBlock.
            self.pending.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.pending.is_empty() {
                let drained = std::mem::take(&mut self.pending);
                let _ = self.flushed_tx.send(drained);
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    let (mut upstream_write, mut upstream_read) = tokio::io::duplex(64 * 1024);
    let (flushed_tx, mut flushed_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut writer = FlushRequiredWriter {
        pending: Vec::new(),
        flushed_tx,
    };

    let copy_task = tokio::spawn(async move {
        copy_with_idle_timeout(&mut upstream_read, &mut writer, Duration::from_secs(5)).await
    });

    // Send a WebSocket-like reply and keep the upstream open (idle waiting for client).
    upstream_write.write_all(b"phx_join_reply_tail").await.unwrap();
    upstream_write.flush().await.unwrap();

    let delivered = timeout(Duration::from_millis(500), flushed_rx.recv())
        .await
        .expect("buffered TLS bytes must flush before copy_with_idle_timeout blocks on next read")
        .expect("channel must remain open");
    assert_eq!(delivered, b"phx_join_reply_tail");

    drop(upstream_write);
    let copied = copy_task.await.unwrap().unwrap();
    assert_eq!(copied, b"phx_join_reply_tail".len() as u64);
}

#[tokio::test]
async fn billing_paused_returns_503_without_origin_dial_and_meters_forwarded_bytes_only() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_bg = Arc::clone(&origin_hits);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = origin_listener.accept().await else {
                break;
            };
            origin_hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut req_buf = [0u8; 2048];
            let _ = s.read(&mut req_buf).await;
            let body = b"METERED_ORIGIN_BODY_PAYLOAD";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.write_all(body).await;
            let _ = s.shutdown().await;
        }
    });

    let bundle = crate::config_sync::ConfigBundle {
        origins: vec![
            OriginEntry {
                host: "paused.example".to_string(),
                origin_type: "public".to_string(),
                origin_scheme: Some("http".to_string()),
                origin_host: Some("127.0.0.1".to_string()),
                origin_port: Some(origin_port),
                atomine_gate: false,
                billing_paused: true,
                ..OriginEntry::default()
            },
            OriginEntry {
                host: "gated.example".to_string(),
                origin_type: "public".to_string(),
                origin_scheme: Some("http".to_string()),
                origin_host: Some("127.0.0.1".to_string()),
                origin_port: Some(origin_port),
                atomine_gate: true,
                billing_paused: false,
                ..OriginEntry::default()
            },
            OriginEntry {
                host: "active.example".to_string(),
                origin_type: "public".to_string(),
                origin_scheme: Some("http".to_string()),
                origin_host: Some("127.0.0.1".to_string()),
                origin_port: Some(origin_port),
                atomine_gate: false,
                billing_paused: false,
                ..OriginEntry::default()
            },
            OriginEntry {
                host: "elektrine.com".to_string(),
                origin_type: "platform".to_string(),
                origin_scheme: Some("http".to_string()),
                origin_host: Some("127.0.0.1".to_string()),
                origin_port: Some(origin_port),
                atomine_gate: false,
                billing_paused: true, // must be clamped to false for platform hosts
                ..OriginEntry::default()
            },
        ],
        ..crate::config_sync::ConfigBundle::default()
    };

    let metrics = Arc::new(EdgeMetrics::default());
    let table = OriginTable::from_bundle(&bundle);
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-billing-test", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::clone(&metrics),
        Some(format!("http://127.0.0.1:{origin_port}")),
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(true, Arc::new(AtomineEdgeGate::generate(4)));

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(edge_listener, state).await;
    });

    // 1. Paused customer domain gets clean 503 Bandwidth Limit Reached, 0 origin dials, 0 forwarded_bytes.
    let mut c1 = TcpStream::connect(edge_addr).await.unwrap();
    c1.write_all(b"GET / HTTP/1.1\r\nHost: paused.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r1 = parse_http_response(&read_raw_http_response(&mut c1).await).unwrap();
    assert_eq!(r1.status, 503);
    assert!(
        String::from_utf8_lossy(&r1.body).contains("Bandwidth Limit Reached"),
        "expected Bandwidth Limit Reached page, got {:?}",
        String::from_utf8_lossy(&r1.body)
    );
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 2. PoW-challenged request on gated.example never dials origin and bills 0 forwarded_bytes.
    let mut c2 = TcpStream::connect(edge_addr).await.unwrap();
    c2.write_all(
        b"GET / HTTP/1.1\r\nHost: gated.example\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let r2 = parse_http_response(&read_raw_http_response(&mut c2).await).unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 3. Forwarded active customer request hits origin and bills forwarded_bytes.
    let mut c3 = TcpStream::connect(edge_addr).await.unwrap();
    c3.write_all(b"GET /hello HTTP/1.1\r\nHost: active.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r3 = parse_http_response(&read_raw_http_response(&mut c3).await).unwrap();
    assert_eq!(r3.status, 200);
    assert_eq!(r3.body, b"METERED_ORIGIN_BODY_PAYLOAD");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 4. Platform host ignores billing_paused=true via enforce_platform_invariants().
    let mut c4 = TcpStream::connect(edge_addr).await.unwrap();
    c4.write_all(b"GET /health HTTP/1.1\r\nHost: elektrine.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r4 = parse_http_response(&read_raw_http_response(&mut c4).await).unwrap();
    assert_eq!(r4.status, 200);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2);

    let snap = metrics.snapshot();
    assert_eq!(
        snap["per_host"]["paused.example"]["forwarded_bytes"]
            .as_u64()
            .unwrap_or(0),
        0
    );
    assert_eq!(
        snap["per_host"]["gated.example"]["forwarded_bytes"]
            .as_u64()
            .unwrap_or(0),
        0
    );
    assert!(
        snap["per_host"]["active.example"]["forwarded_bytes"]
            .as_u64()
            .unwrap_or(0)
            >= b"METERED_ORIGIN_BODY_PAYLOAD".len() as u64
    );
}

#[test]
fn h22_exempt_and_plumbing_paths_fail_closed_on_dot_segments_and_encoding() {
    assert!(!is_atomine_exempt("/api/../admin", &[]));
    assert!(!is_atomine_exempt("/api/%2e%2e/admin", &[]));
    assert!(!is_atomine_exempt("/api/%2E%2E/admin", &[]));
    assert!(!is_atomine_exempt("/health%2f../secret", &[]));
    assert!(!is_atomine_exempt("/assets/./app.js", &[]));
    assert!(!is_atomine_exempt("/api//v1/test", &[]));
    assert!(!is_atomine_exempt("/api\\..\\admin", &[]));
    assert!(!is_atomine_exempt("/api/v1/ok%00", &[]));
    assert!(is_atomine_exempt("/api/v1/health", &[]));
    assert!(is_atomine_exempt("/health", &[]));

    assert!(!is_static_or_edge_plumbing_path("/assets/../login"));
    assert!(!is_static_or_edge_plumbing_path("/assets/%2e%2e/login"));
    assert!(!is_static_or_edge_plumbing_path("/static//file.css"));
    assert!(is_static_or_edge_plumbing_path("/assets/app.js"));
    assert!(is_static_or_edge_plumbing_path("/__atomine_edge/verify"));
}

#[tokio::test]
async fn h24_h25_atomine_rejects_unknown_host_and_ohttp_enforces_pow_l4_billing_and_wildcard_metering() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin_listener.accept().await {
            let (head, leftover) =
                read_http_head(&mut sock, 65536, Duration::from_secs(5))
                    .await
                    .unwrap();
            let _ = read_bounded_body(&mut sock, &head.headers, leftover, 65536)
                .await
                .unwrap();
            let _ = write_http_response(&mut sock, 200, "text/plain", b"OHTTP_WILDCARD_BODY").await;
        }
    });

    let identity = Arc::new(EdgeRuntimeIdentity::generate("edge-h24-h25", 9, None));
    let mut table = OriginTable::default();

    let mut pow_l4 = public_origin("powl4.example", origin_addr.port());
    pow_l4.mode = "pow_blind_l4".to_string();
    table.insert_for_test(pow_l4);

    let mut paused = public_origin("paused-ohttp.example", origin_addr.port());
    paused.billing_paused = true;
    table.insert_for_test(paused);

    table.insert_for_test(public_origin("*.wildmeter.example", origin_addr.port()));

    let metrics = Arc::new(EdgeMetrics::default());
    let state = EdgeProxyState::new(
        identity.clone(),
        Arc::new(RwLock::new(table)),
        metrics.clone(),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(true, Arc::new(AtomineEdgeGate::from_seed_for_test([0x33u8; 32], 4)));

    // 1. Unknown Host on POST /__atomine_edge/verify returns 404 and does not pollute per_host.
    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let serve_state = state.clone();
    tokio::spawn(async move {
        let _ = serve(edge_listener, serve_state).await;
    });

    let body = "challenge=bogus&solution=0&return_to=%2F";
    let mut c_unk = TcpStream::connect(edge_addr).await.unwrap();
    let req = format!(
        "POST /__atomine_edge/verify HTTP/1.1\r\nHost: random-unconfigured-12345.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    c_unk.write_all(req.as_bytes()).await.unwrap();
    let resp_unk = parse_http_response(&read_raw_http_response(&mut c_unk).await).unwrap();
    assert_eq!(resp_unk.status, 404);

    let send_ohttp = |req: BhttpRequest, sk: [u8; 32]| {
        let identity = identity.clone();
        let state = state.clone();
        async move {
            let raw = encode_bhttp_request(&req).unwrap();
            let (enc, ctx) =
                encapsulate_request_deterministic(&identity.ohttp_key_config, &sk, &raw)
                    .unwrap();
            let (status, _, body) = handle_ohttp_request(
                &state,
                IpAddr::from([127, 0, 0, 1]),
                &[],
                "src-h25",
                &enc,
            )
            .await;
            assert_eq!(status, 200);
            let dec = decapsulate_response(&ctx, &body).unwrap();
            decode_bhttp_response(&dec).unwrap()
        }
    };

    // 2. pow_blind_l4 rejected over OHTTP with 421.
    let r_pow = send_ohttp(
        BhttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "powl4.example".into(),
            path: "/".into(),
            headers: vec![],
            body: vec![],
        },
        [0x41; 32],
    )
    .await;
    assert_eq!(r_pow.status, 421);

    // 3. billing_paused customer origin rejected over OHTTP with 503.
    let r_paused = send_ohttp(
        BhttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "paused-ohttp.example".into(),
            path: "/".into(),
            headers: vec![],
            body: vec![],
        },
        [0x42; 32],
    )
    .await;
    assert_eq!(r_paused.status, 503);

    // 4. Wildcard origin forwarded over OHTTP meters forwarded_bytes under "*.wildmeter.example".
    let r_wild = send_ohttp(
        BhttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "sub99.wildmeter.example".into(),
            path: "/ok".into(),
            headers: vec![],
            body: vec![],
        },
        [0x43; 32],
    )
    .await;
    assert_eq!(r_wild.status, 200);
    assert_eq!(r_wild.body, b"OHTTP_WILDCARD_BODY");

    let snap = metrics.snapshot();
    assert!(snap["per_host"].get("random-unconfigured-12345.invalid").is_none());
    assert!(snap["per_host"].get("sub99.wildmeter.example").is_none());
    assert!(
        snap["per_host"]["*.wildmeter.example"]["forwarded_bytes"]
            .as_u64()
            .unwrap_or(0)
            >= b"OHTTP_WILDCARD_BODY".len() as u64
    );
}

#[tokio::test]
async fn high04_edge_source_headers_never_sent_to_non_platform_origins() {
    let external_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let external_addr = external_listener.local_addr().unwrap();
    let external_seen: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let external_seen_bg = Arc::clone(&external_seen);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = external_listener.accept().await {
            let seen = Arc::clone(&external_seen_bg);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nEXT";
                let _ = s.write_all(resp).await;
            });
        }
    });

    let platform_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_addr = platform_listener.local_addr().unwrap();
    let platform_seen: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let platform_seen_bg = Arc::clone(&platform_seen);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = platform_listener.accept().await {
            let seen = Arc::clone(&platform_seen_bg);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPLAT";
                let _ = s.write_all(resp).await;
            });
        }
    });

    let mut table = OriginTable::default();
    // 1. Misconfigured external public origin with send_edge_source_token=true must NEVER receive signed edge source headers!
    let mut external_pub = public_origin("external.example", external_addr.port());
    external_pub.atomine_gate = false;
    external_pub.send_edge_source_token = true;
    table.insert_for_test(external_pub);

    // 2. Misconfigured *.elektrine.com subdomain pointing to external_addr must be clamped to platform_origin_url and never dial external_addr!
    let mut external_sub = public_origin("sub.alice.elektrine.com", external_addr.port());
    external_sub.atomine_gate = false;
    external_sub.send_edge_source_token = true;
    table.insert_for_test(external_sub);

    // 3. Genuine platform origin with send_edge_source_token=true.
    let mut plat = OriginEntry {
        host: "elektrine.com".to_string(),
        origin_type: "platform".to_string(),
        atomine_gate: false,
        send_edge_source_token: true,
        ..OriginEntry::default()
    };
    plat.enforce_platform_invariants();
    table.insert_for_test(plat);

    let hasher = Arc::new(EdgeSourceHasher::from_seed_for_test(
        [0x42u8; 32],
        Some("high04-hmac-secret".to_string()),
    ));
    let conn_sources = Arc::new(ConnSourceMap::default());
    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-h04", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        Some(format!("http://127.0.0.1:{}", platform_addr.port())),
    )
    .with_source_tracking(hasher, conn_sources)
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)));

    // 1. External public origin receives request with ZERO X-Elektrine-Edge-Source headers.
    let (mut c1, s1) = tokio::io::duplex(16 * 1024);
    let st1 = state.clone();
    tokio::spawn(async move {
        let _ = handle_stream(s1, "198.51.100.25".parse().unwrap(), st1).await;
    });
    c1.write_all(b"GET /ext-check HTTP/1.1\r\nHost: external.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r1 = parse_http_response(&read_raw_http_response(&mut c1).await).unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.body, b"EXT");

    // 2. sub.alice.elektrine.com is clamped to platform_origin_url and NEVER dials external_listener.
    let (mut c2, s2) = tokio::io::duplex(16 * 1024);
    let st2 = state.clone();
    tokio::spawn(async move {
        let _ = handle_stream(s2, "198.51.100.25".parse().unwrap(), st2).await;
    });
    c2.write_all(b"GET /sub-check HTTP/1.1\r\nHost: sub.alice.elektrine.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r2 = parse_http_response(&read_raw_http_response(&mut c2).await).unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body, b"PLAT");

    // 3. Genuine platform origin DOES receive X-Elektrine-Edge-Source + Auth.
    let (mut c3, s3) = tokio::io::duplex(16 * 1024);
    tokio::spawn(async move {
        let _ = handle_stream(s3, "198.51.100.25".parse().unwrap(), state).await;
    });
    c3.write_all(b"GET /platform-check HTTP/1.1\r\nHost: elektrine.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r3 = parse_http_response(&read_raw_http_response(&mut c3).await).unwrap();
    assert_eq!(r3.status, 200);
    assert_eq!(r3.body, b"PLAT");

    let ext_recorded = external_seen.lock().unwrap().clone();
    assert_eq!(
        ext_recorded.len(),
        1,
        "external origin must only receive external.example, never sub.alice.elektrine.com"
    );
    assert!(
        !ext_recorded[0]
            .to_ascii_lowercase()
            .contains("x-elektrine-edge-source"),
        "external public origin must NEVER receive X-Elektrine-Edge-Source: {}",
        ext_recorded[0]
    );

    let plat_recorded = platform_seen.lock().unwrap().clone();
    let plat_req = plat_recorded
        .iter()
        .find(|r| r.starts_with("GET /platform-check "))
        .expect("platform origin request recorded");
    assert!(
        plat_req.contains("X-Elektrine-Edge-Source: ")
            && plat_req.contains("X-Elektrine-Edge-Source-Auth: "),
        "genuine platform origin must receive signed X-Elektrine-Edge-Source headers: {plat_req}"
    );
}

#[tokio::test]
async fn high10_tls_allow_rejects_threshold_tls_and_blind_l4_even_in_extra_tls_domains() {
    let mut table = OriginTable::default();
    table.insert_for_test(OriginEntry {
        host: "blind.example.com".to_string(),
        origin_type: "public".to_string(),
        mode: "blind_l4".to_string(),
        ..OriginEntry::default()
    });
    table.insert_for_test(OriginEntry {
        host: "normal.example.com".to_string(),
        origin_type: "public".to_string(),
        mode: "confidential_l7".to_string(),
        ..OriginEntry::default()
    });

    let shares = elektrine_core::p256_shamir_keygen_dealer(2, 3).unwrap();
    let group_pk = *shares[0].group_pubkey();
    let tmp_dir = std::env::temp_dir().join(format!(
        "elektrine-high10-tls-allow-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let tcfg = crate::threshold_tls::MonarchThresholdP256TlsConfig {
        node_id: "edge-test".to_string(),
        key_id: "tls_p256".to_string(),
        platform_domain: "elektrine.com".to_string(),
        monarch_urls: vec!["http://127.0.0.1:1".to_string(), "http://127.0.0.1:2".to_string()],
        api_key: zeroize::Zeroizing::new("test-key".to_string()),
        group_public_key: group_pk,
        allow_edge_csr_signing: false,
    };
    let resolver = Arc::new(
        crate::threshold_tls::DynamicThresholdP256CertResolver::new(tcfg, &tmp_dir, 1_750_000_000)
            .unwrap(),
    );

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-h10", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    // Deliberately include both elektrine.com and blind.example.com in extra_tls_domains
    // to prove handle_tls_allow denies them unconditionally!
    .with_extra_tls_domains(vec![
        "elektrine.com".to_string(),
        "blind.example.com".to_string(),
        "extra-ok.example.com".to_string(),
    ])
    .with_threshold_tls_resolver(Some(resolver));

    let ask = |domain: &str, st: EdgeProxyState| {
        let domain = domain.to_string();
        async move {
            let (mut c, s) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let _ = handle_stream(s, "127.0.0.1".parse().unwrap(), st).await;
            });
            let req = format!(
                "GET /_edge/tls/allow?domain={domain} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            parse_http_response(&read_raw_http_response(&mut c).await).unwrap().status
        }
    };

    assert_eq!(
        ask("elektrine.com", state.clone()).await,
        403,
        "Threshold-TLS domain must be denied on /_edge/tls/allow"
    );
    assert_eq!(
        ask("blind.example.com", state.clone()).await,
        403,
        "blind_l4 domain must be denied on /_edge/tls/allow"
    );
    assert_eq!(ask("normal.example.com", state.clone()).await, 200);
    assert_eq!(ask("extra-ok.example.com", state).await, 200);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn high13_http_head_parsers_reject_bare_lf_cr_and_framing_desync() {
    // 1. read_http_head rejects bare LF-LF desync before CRLF-CRLF, bare LF, and bare CR.
    for bad in [
        b"GET / HTTP/1.1\r\nHost: a.test\n\nSMUGGLED: 1\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: a.test\nX-Foo: 1\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: a.test\rX-Foo: 1\r\n\r\n".as_slice(),
    ] {
        let mut cursor = std::io::Cursor::new(bad);
        assert!(
            read_http_head(&mut cursor, 4096, Duration::from_secs(1))
                .await
                .is_err(),
            "read_http_head must reject malformed head: {:?}",
            String::from_utf8_lossy(bad)
        );
    }

    // 2. read_upstream_response_head rejects bare LF-LF desync, bare LF, and bare CR.
    for bad in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\n\nSMUGGLED\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\nX-Foo: 1\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\rX-Foo: 1\r\n\r\n".as_slice(),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = bad.to_vec();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.write_all(&payload).await;
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut up = UpstreamStream::Plain(tcp);
        assert!(
            read_upstream_response_head(&mut up, 4096, Duration::from_secs(1))
                .await
                .is_err(),
            "read_upstream_response_head must reject malformed head"
        );
    }

    // 3. parse_http_response rejects bare LF-LF desync / bare LF / bare CR.
    assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nX-A: 1\n\nX-B: 2\r\n\r\n").is_err());
    assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nX-A: 1\nX-B: 2\r\n\r\n").is_err());
    assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nX-A: 1\rX-B: 2\r\n\r\n").is_err());
}

#[tokio::test]
async fn med14_keepalive_with_sni_rejects_mismatched_host_with_421() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = origin_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            let _ = s.write_all(resp).await;
        }
    });

    let mut table = OriginTable::default();
    let mut a = public_origin("tenant-a.example", origin_addr.port());
    a.atomine_gate = false;
    table.insert_for_test(a);
    let mut b = public_origin("tenant-b.example", origin_addr.port());
    b.atomine_gate = false;
    table.insert_for_test(b);

    let state = EdgeProxyState::new(
        Arc::new(EdgeRuntimeIdentity::generate("edge-m14", 1, None)),
        Arc::new(RwLock::new(table)),
        Arc::new(EdgeMetrics::default()),
        None,
    )
    .with_allow_private_origins_for_test(true)
    .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)));

    // 1. Cross-tenant Host mismatch (SNI=tenant-a.example, Host=tenant-b.example) -> 421.
    let (mut c1, s1) = tokio::io::duplex(8192);
    let st1 = state.clone();
    tokio::spawn(async move {
        let _ = handle_stream_keepalive_with_sni(
            s1,
            "198.51.100.10".parse().unwrap(),
            st1,
            Some("tenant-a.example".to_string()),
        )
        .await;
    });
    c1.write_all(b"GET / HTTP/1.1\r\nHost: tenant-b.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r1 = parse_http_response(&read_raw_http_response(&mut c1).await).unwrap();
    assert_eq!(r1.status, 421, "SNI/Host mismatch must return 421 Misdirected Request");

    // 2. Duplicate Host header -> 421.
    let (mut c2, s2) = tokio::io::duplex(8192);
    let st2 = state.clone();
    tokio::spawn(async move {
        let _ = handle_stream_keepalive_with_sni(
            s2,
            "198.51.100.10".parse().unwrap(),
            st2,
            Some("tenant-a.example".to_string()),
        )
        .await;
    });
    c2.write_all(b"GET / HTTP/1.1\r\nHost: tenant-a.example\r\nHost: tenant-b.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r2 = parse_http_response(&read_raw_http_response(&mut c2).await).unwrap();
    assert_eq!(r2.status, 421, "duplicate Host on SNI-bound TLS must return 421");

    // 3. Matching Host (case-insensitive + optional :443 port) -> 200 OK.
    let (mut c3, s3) = tokio::io::duplex(8192);
    tokio::spawn(async move {
        let _ = handle_stream_keepalive_with_sni(
            s3,
            "198.51.100.10".parse().unwrap(),
            state,
            Some("tenant-a.example".to_string()),
        )
        .await;
    });
    c3.write_all(b"GET / HTTP/1.1\r\nHost: TENANT-A.EXAMPLE:443\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r3 = parse_http_response(&read_raw_http_response(&mut c3).await).unwrap();
    assert_eq!(r3.status, 200, "normalized matching Host with :port must succeed");
}

#[test]
fn med16_and_low09_strip_x_forwarded_port_and_sanitize_host_header_crlf() {
    let headers = vec![
        ("X-Forwarded-Port".to_string(), "1337".to_string()),
        ("X-Forwarded-Proto".to_string(), "http".to_string()),
        ("Accept".to_string(), "text/html".to_string()),
    ];
    let head = build_upstream_request_head(
        "GET",
        "/test",
        "origin.example\r\nX-Injected: evil",
        &headers,
        &[],
        true,
        true,
        true,
        false,
        None,
        None,
    );
    let lower = head.to_ascii_lowercase();
    assert!(
        !lower.contains("x-forwarded-port"),
        "client-supplied X-Forwarded-Port must be stripped: {head}"
    );
    assert!(
        !lower.contains("x-injected:"),
        "CRLF injection in forward_host must be neutralized: {head}"
    );
    assert!(head.starts_with("GET /test HTTP/1.1\r\nHost: "));
}
