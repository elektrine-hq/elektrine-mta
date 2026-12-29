use super::*;
use data_encoding::HEXLOWER;
use elektrine_core::MonarchOracleNodeKey;

#[tokio::test]
async fn seal_key_multi_rcpt_unseal_410_rotation_and_delay() {
    use elektrine_core::seal_outbound_payload_for_recipients;

    let mx_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mx_port = mx_listener.local_addr().unwrap().port();
    let delivered_msgs = Arc::new(Mutex::new(Vec::<String>::new()));
    let delivered_srv = Arc::clone(&delivered_msgs);

    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = mx_listener.accept().await {
            let cap = Arc::clone(&delivered_srv);
            tokio::spawn(async move {
                let (rh, mut wh) = tcp.split();
                let mut reader = BufReader::new(rh);
                let mut line = String::new();
                wh.write_all(b"220 remote.example ESMTP\r\n").await.unwrap();

                for reply in [
                    &b"250 remote.example\r\n"[..],
                    &b"250 2.1.0 OK\r\n"[..],
                    &b"250 2.1.5 OK\r\n"[..],
                    &b"354 End data\r\n"[..],
                ] {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    wh.write_all(reply).await.unwrap();
                }

                let mut data = String::new();
                loop {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if line == ".\r\n" {
                        break;
                    }
                    data.push_str(&line);
                }
                cap.lock().await.push(data);
                wh.write_all(b"250 2.0.0 Queued\r\n").await.unwrap();
            });
        }
    });

    let srv = PhoenixOutboundServer::new(PhoenixOutboundConfig {
        mx_hostname: "mx.elektrine.com".into(),
        primary_domain: "elektrine.com".into(),
        api_key: Zeroizing::new("seal-test-api-key".into()),
        dkim_dir: None,
        legacy_dkim_dirs: Vec::new(),
        default_dkim_selector: "default".into(),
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

    let (code_unauth, _) = raw_http_call(http_addr, "GET", "/api/v1/seal-key", None, None).await;
    assert_eq!(code_unauth, 401);

    let (code_sk, sk_body) = raw_http_call(
        http_addr,
        "GET",
        "/api/v1/seal-key",
        Some("seal-test-api-key"),
        None,
    )
    .await;
    assert_eq!(code_sk, 200);
    let sk_json: JsonValue = serde_json::from_str(&sk_body).unwrap();
    assert_eq!(sk_json["ok"], json!(true));
    assert_eq!(sk_json["algorithm"], json!("X25519-XChaCha20-Poly1305"));
    let key_id = sk_json["key_id"].as_str().unwrap().to_string();
    assert!(key_id.starts_with("mta_eph_"));
    let pub_bytes: [u8; 32] = BASE64
        .decode(sk_json["public_key"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();

    let (code_st, st_body) =
        raw_http_call(http_addr, "GET", "/status", Some("seal-test-api-key"), None).await;
    assert_eq!(code_st, 200);
    let st_json: JsonValue = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["seal_key"]["key_id"], json!(key_id));

    let backup_mta = OutboundEphemeralSealKey::generate().unwrap();
    let inner_req = json!({
        "from": "alice@elektrine.com",
        "to": ["bob@remote.example"],
        "subject": "Sealed Outbound Payload",
        "text_body": "Zero-plaintext Oban retry test"
    })
    .to_string();

    let env_bytes = seal_outbound_payload_for_recipients(
        &[
            (backup_mta.key_id(), *backup_mta.public_key_bytes()),
            (key_id.as_str(), pub_bytes),
        ],
        inner_req.as_bytes(),
    )
    .unwrap();

    let to_wire_json = |e: &elektrine_core::OutboundSealedEnvelopeBytes| -> String {
        let rcpts: Vec<JsonValue> = e
            .recipients
            .iter()
            .map(|r| {
                json!({
                    "key_id": r.key_id,
                    "epk_x25519": BASE64.encode(&r.epk_x25519),
                    "nonce": BASE64.encode(&r.nonce),
                    "ciphertext": BASE64.encode(&r.ciphertext),
                    "tag": BASE64.encode(&r.tag),
                })
            })
            .collect();
        json!({
            "sealed_envelope": {
                "version": 1,
                "algorithm": "X25519-XChaCha20-Poly1305",
                "recipients": rcpts,
                "payload_nonce": BASE64.encode(&e.payload_nonce),
                "ciphertext": BASE64.encode(&e.ciphertext),
                "tag": BASE64.encode(&e.tag),
            }
        })
        .to_string()
    };

    let wire_body = to_wire_json(&env_bytes);
    assert!(!wire_body.contains("Sealed Outbound Payload"));

    let (code_first, resp_first) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/send",
        Some("seal-test-api-key"),
        Some(&wire_body),
    )
    .await;
    assert_eq!(code_first, 200, "/api/v1/send failed: {resp_first}");

    // Replaying the exact same sealed_envelope ciphertext MUST be rejected (409).
    let (code_replay, resp_replay) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/send-sealed",
        Some("seal-test-api-key"),
        Some(&wire_body),
    )
    .await;
    assert_eq!(
        code_replay, 409,
        "replayed sealed_envelope must be rejected: {resp_replay}"
    );

    // A freshly sealed envelope for /api/v1/send-sealed succeeds cleanly.
    let env_bytes_2 = seal_outbound_payload_for_recipients(
        &[
            (backup_mta.key_id(), *backup_mta.public_key_bytes()),
            (key_id.as_str(), pub_bytes),
        ],
        inner_req.as_bytes(),
    )
    .unwrap();
    let wire_body_2 = to_wire_json(&env_bytes_2);
    let (code_second, resp_second) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/send-sealed",
        Some("seal-test-api-key"),
        Some(&wire_body_2),
    )
    .await;
    assert_eq!(
        code_second, 200,
        "/api/v1/send-sealed failed: {resp_second}"
    );
    assert_eq!(delivered_msgs.lock().await.len(), 2);
    assert!(delivered_msgs.lock().await[0].contains("Subject: Sealed Outbound Payload"));

    let stale_env = seal_outbound_payload_for_recipients(
        &[(backup_mta.key_id(), *backup_mta.public_key_bytes())],
        inner_req.as_bytes(),
    )
    .unwrap();
    let stale_wire = to_wire_json(&stale_env);
    let (code_410, resp_410) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/send",
        Some("seal-test-api-key"),
        Some(&stale_wire),
    )
    .await;
    assert_eq!(code_410, 410);
    let json_410: JsonValue = serde_json::from_str(&resp_410).unwrap();
    assert_eq!(json_410["ok"], json!(false));
    assert_eq!(json_410["error"], json!("ephemeral_key_rotated"));
    assert_eq!(json_410["seal_key"]["key_id"], json!(key_id));

    let delayed_req = json!({
        "from": "alice@elektrine.com",
        "to": ["bob@remote.example"],
        "subject": "Delayed Anti-Correlation Mail",
        "text_body": "Held in encrypted RAM ring",
        "min_delay_ms": 350
    })
    .to_string();
    let (code_202, resp_202) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/send",
        Some("seal-test-api-key"),
        Some(&delayed_req),
    )
    .await;
    assert_eq!(code_202, 202, "expected 202 Accepted, got: {resp_202}");
    let json_202: JsonValue = serde_json::from_str(&resp_202).unwrap();
    assert_eq!(json_202["ok"], json!(true));
    assert_eq!(json_202["queued"], json!(true));
    assert_eq!(json_202["deferred_in_ram"], json!(true));
    assert_eq!(
        delivered_msgs.lock().await.len(),
        2,
        "message must still be held in RAM before min_delay_ms expires"
    );

    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(delivered_msgs.lock().await.len(), 3);
    assert!(delivered_msgs.lock().await[2].contains("Subject: Delayed Anti-Correlation Mail"));

    assert_eq!(st_json["seal_key"]["ed25519_pub"], sk_json["ed25519_pub"]);
    assert_eq!(st_json["seal_key"]["signature"], sk_json["signature"]);
    let ed_pub_arr: [u8; 32] = BASE64
        .decode(sk_json["ed25519_pub"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let sig_arr: [u8; 64] = BASE64
        .decode(sk_json["signature"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    assert!(elektrine_core::verify_outbound_seal_key_descriptor(
        &key_id,
        "X25519-XChaCha20-Poly1305",
        &pub_bytes,
        &ed_pub_arr,
        &sig_arr,
    ));
    let mut bad_sig = sig_arr;
    bad_sig[0] ^= 0xff;
    assert!(!elektrine_core::verify_outbound_seal_key_descriptor(
        &key_id,
        "X25519-XChaCha20-Poly1305",
        &pub_bytes,
        &ed_pub_arr,
        &bad_sig,
    ));

    assert_eq!(
        sk_json["xwing_algorithm"],
        json!("X-Wing-XChaCha20-Poly1305")
    );
    let xwing_pub_arr: [u8; elektrine_core::XWING_PUBLIC_KEY_LEN] = BASE64
        .decode(sk_json["xwing_public_key"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let xwing_sig_arr: [u8; 64] = BASE64
        .decode(sk_json["xwing_signature"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    assert!(elektrine_core::verify_outbound_xwing_seal_key_descriptor(
        &key_id,
        "X-Wing-XChaCha20-Poly1305",
        &xwing_pub_arr,
        &ed_pub_arr,
        &xwing_sig_arr,
    ));
    assert_eq!(
        st_json["seal_key"]["bundle_signature"],
        sk_json["bundle_signature"]
    );
    let bundle_sig_arr: [u8; 64] = BASE64
        .decode(sk_json["bundle_signature"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    assert!(elektrine_core::verify_outbound_bundle_seal_key_descriptor(
        &key_id,
        "X25519-XChaCha20-Poly1305",
        &pub_bytes,
        "X-Wing-XChaCha20-Poly1305",
        &xwing_pub_arr,
        &ed_pub_arr,
        &bundle_sig_arr,
    ));
    let mut bad_bundle_sig = bundle_sig_arr;
    bad_bundle_sig[0] ^= 0xff;
    assert!(!elektrine_core::verify_outbound_bundle_seal_key_descriptor(
        &key_id,
        "X25519-XChaCha20-Poly1305",
        &pub_bytes,
        "X-Wing-XChaCha20-Poly1305",
        &xwing_pub_arr,
        &ed_pub_arr,
        &bad_bundle_sig,
    ));
    let xwing_inner = json!({
        "from": "alice@elektrine.com",
        "to": "bob@remote.example",
        "subject": "X-Wing PQ Sealed Mail",
        "text": "Sealed with CFRG X-Wing (ML-KEM-768 + X25519)."
    })
    .to_string();
    let xwing_env = elektrine_core::seal_outbound_xwing_payload_for_recipients(
        &[(&key_id, xwing_pub_arr)],
        xwing_inner.as_bytes(),
    )
    .unwrap();
    let xwing_wire = json!({
        "sealed_envelope": {
            "version": 2,
            "algorithm": "X-Wing-XChaCha20-Poly1305",
            "recipients": xwing_env.recipients.iter().map(|r| json!({
                "key_id": r.key_id,
                "ct_xwing": BASE64.encode(&r.ct_xwing),
                "nonce": BASE64.encode(&r.nonce),
                "ciphertext": BASE64.encode(&r.ciphertext),
                "tag": BASE64.encode(&r.tag),
            })).collect::<Vec<_>>(),
            "payload_nonce": BASE64.encode(&xwing_env.payload_nonce),
            "ciphertext": BASE64.encode(&xwing_env.ciphertext),
            "tag": BASE64.encode(&xwing_env.tag),
        }
    })
    .to_string();
    let (xwing_code, _) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/send-sealed",
        Some("seal-test-api-key"),
        Some(&xwing_wire),
    )
    .await;
    assert_eq!(xwing_code, 200);
    assert_eq!(delivered_msgs.lock().await.len(), 4);
    assert!(delivered_msgs.lock().await[3].contains("Subject: X-Wing PQ Sealed Mail"));

    let raw_with_leaks = concat!(
        "From: alice@elektrine.com\r\n",
        "To: bob@remote.example\r\n",
        "Bcc: secret-bcc@elektrine.com,\r\n\tsecond-bcc@elektrine.com\r\n",
        "Received: from [192.168.1.55] by localbridge\r\n\twith ESMTP; Mon, 16 Nov 2026 10:00:00 +0000\r\n",
        "X-Originating-IP: [198.51.100.42]\r\n",
        "X-Forwarded-For: 203.0.113.9\r\n",
        "X-Real-IP: 203.0.113.10\r\n",
        "X-Client-IP: 203.0.113.11\r\n",
        "User-Agent: Mozilla/5.0 Thunderbird/128.0\r\n",
        "X-Mailer: Apple Mail (2.3774)\r\n",
        "Subject: Raw Relay Privacy Scrub\r\n",
        "Message-ID: <raw-scrub-1@elektrine.com>\r\n",
        "\r\n",
        "Body text mentioning User-Agent: preserved in body!\r\n"
    );
    let raw_send_req = json!({
        "from": "alice@elektrine.com",
        "to": ["bob@remote.example"],
        "raw_base64": BASE64.encode(raw_with_leaks.as_bytes()),
    })
    .to_string();
    let (code_raw, resp_raw) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/send",
        Some("seal-test-api-key"),
        Some(&raw_send_req),
    )
    .await;
    assert_eq!(code_raw, 200, "raw_base64 send failed: {resp_raw}");
    let delivered_raw = delivered_msgs.lock().await.last().cloned().unwrap();
    let (top_headers, body_part) = delivered_raw.split_once("\r\n\r\n").unwrap();
    for forbidden in [
        "secret-bcc@elektrine.com",
        "second-bcc@elektrine.com",
        "192.168.1.55",
        "198.51.100.42",
        "203.0.113.9",
        "203.0.113.10",
        "203.0.113.11",
        "Thunderbird/128.0",
        "Apple Mail",
    ] {
        assert!(
            !top_headers.contains(forbidden),
            "raw_base64 leaked '{forbidden}' in top-level headers:\n{top_headers}"
        );
    }
    assert!(top_headers.contains("Subject: Raw Relay Privacy Scrub"));
    assert!(body_part.contains("Body text mentioning User-Agent: preserved in body!"));
}

#[tokio::test]
async fn monarch_blind_oracle_sealed_503_and_auth_401() {
    let srv = PhoenixOutboundServer::new_with_monarch(
        base_test_outbound_cfg("monarch-auth-key"),
        MonarchBlindOracleConfig::default(),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.serve_http(listener).await;
    });

    for route in [
        "/api/v1/blind/eval",
        "/api/v1/blind/burner-encode",
        "/api/v1/blind/burner-decode",
    ] {
        let (code_unauth, _) =
            raw_http_call(addr, "POST", route, Some("bad-key"), Some("{}")).await;
        assert_eq!(code_unauth, 401);

        let (code_sealed, body_sealed) =
            raw_http_call(addr, "POST", route, Some("monarch-auth-key"), Some("{}")).await;
        assert_eq!(
            code_sealed, 503,
            "route {route} must return 503 when sealed"
        );
        let j: JsonValue = serde_json::from_str(&body_sealed).unwrap();
        assert_eq!(j["error"], json!("monarch_oracle_sealed"));
    }
}

#[tokio::test]
async fn monarch_http_eval_batch_burner_and_oracle_only() {
    use elektrine_core::{voprf_client_blind, voprf_client_unblind_and_finalize};

    let env_map: HashMap<&str, &str> = [
        ("ELEKTRINE_MONARCH_NODE_ID", "2"),
        ("ELEKTRINE_BLIND_HALF_B", "monarch-node2-test-seed-v1"),
        ("ELEKTRINE_ORACLE_ONLY", "1"),
    ]
    .into_iter()
    .collect();

    let monarch_cfg =
        MonarchBlindOracleConfig::from_lookup(|k| env_map.get(k).map(|s| (*s).to_string()))
            .expect("parse monarch config");
    assert!(monarch_cfg.oracle_only);

    let srv = PhoenixOutboundServer::new_with_monarch(
        base_test_outbound_cfg("oracle-node2-api-key"),
        monarch_cfg,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.serve_http(listener).await;
    });

    let (st_code, st_body) =
        raw_http_call(addr, "GET", "/status", Some("oracle-node2-api-key"), None).await;
    assert_eq!(st_code, 200);
    let st_json: JsonValue = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["oracle_only"], json!(true));
    assert_eq!(st_json["monarch_enabled"], json!(true));
    assert_eq!(st_json["monarch_node_id"], json!(2));

    let expected_local_key =
        MonarchOracleNodeKey::from_secret_seed(b"monarch-node2-test-seed-v1", 2);
    assert_eq!(
        st_json["monarch_canary"].as_str(),
        Some(expected_local_key.canary_hex())
    );

    let (send_code, send_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/send",
        Some("oracle-node2-api-key"),
        Some(r#"{"from":"a@elektrine.com","to":["b@example.org"],"text_body":"hi"}"#),
    )
    .await;
    assert_eq!(send_code, 503);
    assert!(send_body.contains("oracle_only_mode"));

    let email_input = b"alice@elektrine.com";
    let (blinded_1, state_1) = voprf_client_blind(email_input).unwrap();
    let eval_req = json!({ "blinded_hex": HEXLOWER.encode(&blinded_1) }).to_string();
    let (eval_code, eval_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("oracle-node2-api-key"),
        Some(&eval_req),
    )
    .await;
    assert_eq!(eval_code, 200, "eval failed: {eval_body}");
    let eval_json: JsonValue = serde_json::from_str(&eval_body).unwrap();
    assert_eq!(eval_json["node_id"], json!(2));
    assert_eq!(eval_json["canary"], json!(expected_local_key.canary_hex()));
    let evaluated_hex = eval_json["evaluated_hex"].as_str().unwrap();
    assert_eq!(evaluated_hex.len(), 1024);
    let evaluated_512: [u8; 512] = HEXLOWER
        .decode(evaluated_hex.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let out_http =
        voprf_client_unblind_and_finalize(email_input, &state_1, &evaluated_512).unwrap();

    let (blinded_local, state_local) = voprf_client_blind(email_input).unwrap();
    let eval_local = expected_local_key.evaluate(&blinded_local).unwrap();
    let out_local =
        voprf_client_unblind_and_finalize(email_input, &state_local, &eval_local).unwrap();
    assert_eq!(*out_http, *out_local);

    let (b_a, st_a) = voprf_client_blind(email_input).unwrap();
    let (b_b, st_b) = voprf_client_blind(b"bob@elektrine.com").unwrap();
    let batch_req = json!({
        "blinded_batch": [HEXLOWER.encode(&b_a), HEXLOWER.encode(&b_b)]
    })
    .to_string();
    let (b_code, b_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("oracle-node2-api-key"),
        Some(&batch_req),
    )
    .await;
    assert_eq!(b_code, 200, "batch eval failed: {b_body}");
    let b_json: JsonValue = serde_json::from_str(&b_body).unwrap();
    let arr = b_json["evaluated_batch"].as_array().unwrap();
    assert_eq!(arr.len(), 2);
    let z_a: [u8; 512] = HEXLOWER
        .decode(arr[0].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let z_b: [u8; 512] = HEXLOWER
        .decode(arr[1].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let out_a_batch = voprf_client_unblind_and_finalize(email_input, &st_a, &z_a).unwrap();
    let out_b_batch = voprf_client_unblind_and_finalize(b"bob@elektrine.com", &st_b, &z_b).unwrap();
    assert_eq!(*out_a_batch, *out_http);
    assert_ne!(*out_a_batch, *out_b_batch);

    let mut qnr_5 = [0u8; 512];
    qnr_5[511] = 5;
    let (bad_code, _) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("oracle-node2-api-key"),
        Some(&json!({"blinded_hex": HEXLOWER.encode(&qnr_5)}).to_string()),
    )
    .await;
    assert_eq!(bad_code, 400);

    let (bad_hex_code, _) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("oracle-node2-api-key"),
        Some(r#"{"blinded_hex":"deadbeef"}"#),
    )
    .await;
    assert_eq!(bad_hex_code, 400);

    let oversized_batch: Vec<String> = (0..17).map(|_| HEXLOWER.encode(&b_a)).collect();
    let (over_code, _) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("oracle-node2-api-key"),
        Some(&json!({"blinded_batch": oversized_batch}).to_string()),
    )
    .await;
    assert_eq!(over_code, 400);

    let masked_uuid_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let enc_req = json!({
        "masked_uuid_hex": masked_uuid_hex,
        "alias_index": 42,
        "domain": "elektrine.com"
    })
    .to_string();
    let (enc_code, enc_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/burner-encode",
        Some("oracle-node2-api-key"),
        Some(&enc_req),
    )
    .await;
    assert_eq!(enc_code, 200, "burner-encode failed: {enc_body}");
    let enc_json: JsonValue = serde_json::from_str(&enc_body).unwrap();
    let burner_email = enc_json["burner_email"].as_str().unwrap();
    let (local_part, dom_part) = burner_email.split_once('@').unwrap();
    assert_eq!(local_part.len(), 55);
    assert_eq!(dom_part, "elektrine.com");
    assert_eq!(enc_json["canary"], json!(expected_local_key.canary_hex()));

    let dec_req = json!({ "recipient_email": burner_email }).to_string();
    let (dec_code, dec_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/burner-decode",
        Some("oracle-node2-api-key"),
        Some(&dec_req),
    )
    .await;
    assert_eq!(dec_code, 200);
    let dec_json: JsonValue = serde_json::from_str(&dec_body).unwrap();
    assert_eq!(dec_json["valid"], json!(true));
    assert_eq!(dec_json["masked_uuid_hex"], json!(masked_uuid_hex));
    assert_eq!(dec_json["alias_index"], json!(42));

    let (inv_code, inv_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/burner-decode",
        Some("oracle-node2-api-key"),
        Some(r#"{"recipient_email":"alice@elektrine.com"}"#),
    )
    .await;
    assert_eq!(inv_code, 200);
    let inv_json: JsonValue = serde_json::from_str(&inv_body).unwrap();
    assert_eq!(inv_json["valid"], json!(false));
}

#[tokio::test]
async fn monarch_blind_oracle_shamir_2_of_3_http_multi_node_e2e() {
    use elektrine_core::{
        shamir_split_scalar_mod_q, voprf_client_blind, voprf_client_unblind_and_finalize,
        voprf_combine_threshold_evaluations,
    };

    let master = MonarchOracleNodeKey::from_secret_seed(b"http-2of3-master-ceremony", 1);
    let shares =
        shamir_split_scalar_mod_q(&master.to_scalar_be_zeroizing(), 2, &[1, 2, 3]).unwrap();

    let mut node_addrs: Vec<(u16, SocketAddr)> = Vec::new();
    for &&(nid, ref share_bytes) in &[&shares[0], &shares[2]] {
        let share_hex = HEXLOWER.encode(&**share_bytes);
        let nid_str = nid.to_string();
        let monarch_cfg = MonarchBlindOracleConfig::from_lookup(|k| match k {
            "ELEKTRINE_MONARCH_NODE_ID" => Some(nid_str.clone()),
            "ELEKTRINE_MONARCH_SCALAR_HEX" => Some(share_hex.clone()),
            "ELEKTRINE_ORACLE_ONLY" => Some("1".into()),
            _ => None,
        })
        .unwrap();
        let srv = PhoenixOutboundServer::new_with_monarch(
            base_test_outbound_cfg("shamir-api-key"),
            monarch_cfg,
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv.serve_http(l).await;
        });
        node_addrs.push((nid, a));
    }

    let input = b"threshold-inbox@elektrine.com";
    let (blinded, state) = voprf_client_blind(input).unwrap();
    let req_body = json!({ "blinded_hex": HEXLOWER.encode(&blinded) }).to_string();

    let mut partials = Vec::new();
    for (nid, addr) in node_addrs {
        let (code, resp) = raw_http_call(
            addr,
            "POST",
            "/api/v1/blind/eval",
            Some("shamir-api-key"),
            Some(&req_body),
        )
        .await;
        assert_eq!(code, 200);
        let j: JsonValue = serde_json::from_str(&resp).unwrap();
        assert_eq!(j["node_id"], json!(nid));
        let z_arr: [u8; 512] = HEXLOWER
            .decode(j["evaluated_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        partials.push((nid, z_arr));
    }

    let combined_z = voprf_combine_threshold_evaluations(&partials).unwrap();
    let master_z = master.evaluate(&blinded).unwrap();
    assert_eq!(combined_z, master_z);

    let final_out = voprf_client_unblind_and_finalize(input, &state, &combined_z).unwrap();
    let expected_out = voprf_client_unblind_and_finalize(input, &state, &master_z).unwrap();
    assert_eq!(*final_out, *expected_out);
}

#[tokio::test]
async fn monarch_blind_oracle_token_bucket_rate_limiter_429() {
    let siv_key = Arc::new(Zeroizing::new([0x5Au8; 64]));
    let oracle_key = Arc::new(MonarchOracleNodeKey::from_secret_seed(b"ratelimit-seed", 1));
    let monarch_cfg = MonarchBlindOracleConfig {
        oracle_key: Some(oracle_key),
        r255_key: None,
        alias_siv_key: Some(siv_key),
        blind_rps: 0.5,
        blind_burst: 3.0,
        oracle_only: true,
        ephemeral_r255_locked: false,
        ..Default::default()
    };

    let srv =
        PhoenixOutboundServer::new_with_monarch(base_test_outbound_cfg("rl-api-key"), monarch_cfg)
            .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.serve_http(listener).await;
    });

    let decode_body = r#"{"recipient_email":"notaburner@elektrine.com"}"#;
    for _ in 0..2 {
        let (code, _) = raw_http_call(
            addr,
            "POST",
            "/api/v1/blind/burner-decode",
            Some("rl-api-key"),
            Some(decode_body),
        )
        .await;
        assert_eq!(code, 200);
    }

    let batch_two = json!({
        "blinded_batch": ["aa".repeat(512), "bb".repeat(512)]
    })
    .to_string();
    let (batch_code, _) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("rl-api-key"),
        Some(&batch_two),
    )
    .await;
    assert_eq!(batch_code, 429);

    let (third_code, _) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/burner-decode",
        Some("rl-api-key"),
        Some(decode_body),
    )
    .await;
    assert_eq!(third_code, 200);

    let (fourth_code, fourth_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/burner-decode",
        Some("rl-api-key"),
        Some(decode_body),
    )
    .await;
    assert_eq!(fourth_code, 429);
    assert!(fourth_body.contains("rate_limit_exceeded"));

    let (_, prom) = raw_http_call(addr, "GET", "/metrics", Some("rl-api-key"), None).await;
    assert!(prom.contains("elektrine_http_api_rate_limited_total 2"));
}

#[tokio::test]
async fn monarch_ram_only_unseal_seal_and_tmpfs_file_unlink() {
    use elektrine_core::{voprf_client_blind, voprf_client_unblind_and_finalize};

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let secret_file = std::env::temp_dir().join(format!("elektrine_monarch_half_b_test_{unique}"));
    fs::write(&secret_file, b"  ephemeral-ram-seed-iceland-node-2 \n").unwrap();
    let secret_file_str = secret_file.to_str().unwrap().to_string();

    let file_cfg = MonarchBlindOracleConfig::from_lookup(|k| match k {
        "ELEKTRINE_MONARCH_NODE_ID" => Some("2".into()),
        "ELEKTRINE_BLIND_HALF_B_FILE" => Some(secret_file_str.clone()),
        "ELEKTRINE_UNLINK_SECRET_FILES" => Some("1".into()),
        _ => None,
    })
    .unwrap();

    assert!(file_cfg.oracle_key.is_some());
    assert!(file_cfg.alias_siv_key.is_some());
    assert!(
        !secret_file.exists(),
        "tmpfs secret file must be overwritten and unlinked immediately after startup"
    );

    let sealed_cfg = MonarchBlindOracleConfig {
        oracle_key: None,
        r255_key: None,
        alias_siv_key: None,
        blind_rps: 500.0,
        blind_burst: 1000.0,
        oracle_only: true,
        ephemeral_r255_locked: false,
        ..Default::default()
    };
    let srv = PhoenixOutboundServer::new_with_monarch(
        base_test_outbound_cfg("unseal-api-key"),
        sealed_cfg,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.serve_http(listener).await;
    });

    let (blinded, state) = voprf_client_blind(b"ram-only@elektrine.com").unwrap();
    let eval_req = json!({ "blinded_hex": HEXLOWER.encode(&blinded) }).to_string();

    let (c_sealed, b_sealed) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("unseal-api-key"),
        Some(&eval_req),
    )
    .await;
    assert_eq!(c_sealed, 503);
    assert!(b_sealed.contains("monarch_oracle_sealed"));

    let unseal_req = json!({
        "node_id": 3,
        "blind_half_b": "pure-ram-loopback-unseal-seed-v1"
    })
    .to_string();
    let (c_unseal, b_unseal) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/unseal",
        Some("unseal-api-key"),
        Some(&unseal_req),
    )
    .await;
    assert_eq!(c_unseal, 200);
    let j_unseal: JsonValue = serde_json::from_str(&b_unseal).unwrap();
    assert_eq!(j_unseal["sealed"], json!(false));
    assert_eq!(j_unseal["node_id"], json!(3));

    let (c_eval, b_eval) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("unseal-api-key"),
        Some(&eval_req),
    )
    .await;
    assert_eq!(c_eval, 200);
    let j_eval: JsonValue = serde_json::from_str(&b_eval).unwrap();
    let z_arr: [u8; 512] = HEXLOWER
        .decode(j_eval["evaluated_hex"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let _out =
        voprf_client_unblind_and_finalize(b"ram-only@elektrine.com", &state, &z_arr).unwrap();

    let (c_seal, b_seal) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/seal",
        Some("unseal-api-key"),
        Some("{}"),
    )
    .await;
    assert_eq!(c_seal, 200);
    assert!(b_seal.contains("\"sealed\":true"));

    let (c_after, _) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("unseal-api-key"),
        Some(&eval_req),
    )
    .await;
    assert_eq!(c_after, 503);

    let c_2of2 = generate_monarch_ceremony(2, 2).unwrap();
    assert_eq!(c_2of2.node_tokens.len(), 2);
    assert!(c_2of2.node_tokens[1].1.starts_with("mk1s:2:"));

    let token_unseal_req = json!({ "share_token": &*c_2of2.node_tokens[1].1 }).to_string();
    let (c_tok, b_tok) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/unseal",
        Some("unseal-api-key"),
        Some(&token_unseal_req),
    )
    .await;
    assert_eq!(c_tok, 200);
    let j_tok: JsonValue = serde_json::from_str(&b_tok).unwrap();
    assert_eq!(j_tok["node_id"], json!(2));

    let c_2of3 = generate_monarch_ceremony(3, 2).unwrap();
    assert_eq!(c_2of3.node_tokens.len(), 3);
    assert!(c_2of3.node_tokens[2].1.starts_with("mk1t:3:"));
    let p3 = parse_monarch_share_token(&c_2of3.node_tokens[2].1).unwrap();
    assert_eq!(p3.oracle_key.unwrap().node_id(), 3);
    assert!(p3.alias_siv_key.is_some());
}

#[tokio::test]
async fn monarch_dual_slot_rotation_retire_and_reshare_tokens() {
    use elektrine_core::{
        voprf_client_blind, voprf_client_unblind_and_finalize, voprf_combine_threshold_evaluations,
    };

    let c1 = generate_monarch_ceremony(2, 2).unwrap();
    assert_eq!(c1.v1_pubkeys.len(), 2);
    assert_eq!(c1.r255_pubkeys.len(), 2);
    let t1 = c1.node_tokens[0].1.as_str();
    let t2 = c1.node_tokens[1].1.as_str();
    let reshared = reshare_monarch_tokens(&[t1, t2], false, 2, 3).unwrap();
    assert_eq!(reshared.threshold, 2);
    assert_eq!(reshared.nodes, 3);
    assert_eq!(reshared.node_tokens.len(), 3);
    assert_eq!(reshared.v1_pubkeys.len(), 3);
    assert_eq!(reshared.r255_pubkeys.len(), 3);
    assert!(reshared.node_tokens[0].1.starts_with("mk2h:1:"));

    let k1_orig = parse_monarch_share_token(t1).unwrap();
    let k2_orig = parse_monarch_share_token(t2).unwrap();
    let r1 = parse_monarch_share_token(&reshared.node_tokens[0].1).unwrap();
    let r3 = parse_monarch_share_token(&reshared.node_tokens[2].1).unwrap();
    assert_eq!(
        c1.v1_pubkeys[0].1,
        HEXLOWER.encode(k1_orig.oracle_key.as_ref().unwrap().public_key_be())
    );
    assert_eq!(
        c1.r255_pubkeys[0].1,
        HEXLOWER.encode(k1_orig.r255_key.as_ref().unwrap().public_key_bytes())
    );
    assert_eq!(
        reshared.v1_pubkeys[0].1,
        HEXLOWER.encode(r1.oracle_key.as_ref().unwrap().public_key_be())
    );
    assert_eq!(
        reshared.r255_pubkeys[0].1,
        HEXLOWER.encode(r1.r255_key.as_ref().unwrap().public_key_bytes())
    );
    assert_eq!(
        &**k1_orig.alias_siv_key.unwrap(),
        &**r1.alias_siv_key.unwrap()
    );

    let (blinded, state) = voprf_client_blind(b"rotate@elektrine.com").unwrap();
    let z_orig_1 = k1_orig.oracle_key.unwrap().evaluate(&blinded).unwrap();
    let z_orig_2 = k2_orig.oracle_key.unwrap().evaluate(&blinded).unwrap();
    let z_r1 = r1.oracle_key.unwrap().evaluate(&blinded).unwrap();
    let z_r3 = r3.oracle_key.unwrap().evaluate(&blinded).unwrap();
    let z_thresh = voprf_combine_threshold_evaluations(&[(1, z_r1), (3, z_r3)]).unwrap();
    let hash_reshared =
        voprf_client_unblind_and_finalize(b"rotate@elektrine.com", &state, &z_thresh).unwrap();
    let reshared_1 = reshare_monarch_tokens(
        &[&reshared.node_tokens[0].1, &reshared.node_tokens[2].1],
        true,
        1,
        1,
    )
    .unwrap();
    let k_single = parse_monarch_share_token(&reshared_1.node_tokens[0].1).unwrap();
    let z_single = k_single.oracle_key.unwrap().evaluate(&blinded).unwrap();
    assert_eq!(z_single, z_thresh);
    let _ = (z_orig_1, z_orig_2, hash_reshared);

    let c_epoch1 = generate_monarch_ceremony(1, 1).unwrap();
    let c_epoch2 = generate_monarch_ceremony(1, 1).unwrap();

    let sealed_cfg = MonarchBlindOracleConfig {
        oracle_key: None,
        r255_key: None,
        alias_siv_key: None,
        blind_rps: 500.0,
        blind_burst: 1000.0,
        oracle_only: true,
        ephemeral_r255_locked: false,
        ..Default::default()
    };
    let srv =
        PhoenixOutboundServer::new_with_monarch(base_test_outbound_cfg("rot-api-key"), sealed_cfg)
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.serve_http(listener).await;
    });

    let (c, _) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/unseal",
        Some("rot-api-key"),
        Some(&json!({"share_token": *c_epoch1.node_tokens[0].1}).to_string()),
    )
    .await;
    assert_eq!(c, 200);

    let (c, enc1_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/burner-encode",
        Some("rot-api-key"),
        Some(
            &json!({
                "masked_uuid_hex": "00112233445566778899aabbccddeeff",
                "alias_index": 7,
                "domain": "elektrine.com"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(c, 200);
    let enc1_json: JsonValue = serde_json::from_str(&enc1_body).unwrap();
    let burner_epoch1 = enc1_json["burner_email"].as_str().unwrap().to_string();

    let eval_active_req = json!({"blinded_hex": HEXLOWER.encode(&blinded)}).to_string();
    let (c, eval1_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("rot-api-key"),
        Some(&eval_active_req),
    )
    .await;
    assert_eq!(c, 200);
    let eval1_hex = serde_json::from_str::<JsonValue>(&eval1_body).unwrap()["evaluated_hex"]
        .as_str()
        .unwrap()
        .to_string();

    let (c, rot_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/unseal",
        Some("rot-api-key"),
        Some(
            &json!({
                "share_token": *c_epoch2.node_tokens[0].1,
                "promote_current_to_previous": true
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(c, 200);
    let rot_json: JsonValue = serde_json::from_str(&rot_body).unwrap();
    assert_eq!(rot_json["previous_enabled"], json!(true));

    let (c, st_body) = raw_http_call(addr, "GET", "/status", Some("rot-api-key"), None).await;
    assert_eq!(c, 200);
    let st_json: JsonValue = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["monarch_enabled"], json!(true));
    assert_eq!(st_json["monarch_previous_enabled"], json!(true));

    let (c, eval2_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("rot-api-key"),
        Some(&eval_active_req),
    )
    .await;
    assert_eq!(c, 200);
    let eval2_hex = serde_json::from_str::<JsonValue>(&eval2_body).unwrap()["evaluated_hex"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(eval2_hex, eval1_hex);

    let eval_prev_req = json!({
        "blinded_hex": HEXLOWER.encode(&blinded),
        "key_slot": "previous"
    })
    .to_string();
    let (c, eval_prev_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("rot-api-key"),
        Some(&eval_prev_req),
    )
    .await;
    assert_eq!(c, 200);
    let eval_prev_hex =
        serde_json::from_str::<JsonValue>(&eval_prev_body).unwrap()["evaluated_hex"]
            .as_str()
            .unwrap()
            .to_string();
    assert_eq!(eval_prev_hex, eval1_hex);

    let (c, dec1_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/burner-decode",
        Some("rot-api-key"),
        Some(&json!({"recipient_email": burner_epoch1}).to_string()),
    )
    .await;
    assert_eq!(c, 200);
    let dec1_json: JsonValue = serde_json::from_str(&dec1_body).unwrap();
    assert_eq!(dec1_json["valid"], json!(true));
    assert_eq!(dec1_json["key_slot"], json!("previous"));
    assert_eq!(dec1_json["alias_index"], json!(7));

    let (c, ret_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/retire-previous",
        Some("rot-api-key"),
        Some("{}"),
    )
    .await;
    assert_eq!(c, 200);
    assert_eq!(
        serde_json::from_str::<JsonValue>(&ret_body).unwrap()["previous_enabled"],
        json!(false)
    );

    let (c, _) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval",
        Some("rot-api-key"),
        Some(&eval_prev_req),
    )
    .await;
    assert_eq!(c, 503);

    let (c, dec1_after) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/burner-decode",
        Some("rot-api-key"),
        Some(&json!({"recipient_email": burner_epoch1}).to_string()),
    )
    .await;
    assert_eq!(c, 200);
    assert_eq!(
        serde_json::from_str::<JsonValue>(&dec1_after).unwrap()["valid"],
        json!(false)
    );
}

#[tokio::test]
async fn monarch_r255_eval_dleq_rotation_and_rekey_delta_http() {
    use elektrine_core::{
        R255DleqProof, r255_apply_rekey_delta, r255_hash_to_point, r255_verify_dleq_batch,
    };

    let c_old = generate_monarch_ceremony(1, 1).unwrap();
    let c_new = generate_monarch_r255_ceremony(1, 1).unwrap();
    assert!(c_new.node_tokens[0].1.starts_with("mk2t:1:"));

    let delta_hex = compute_monarch_r255_rekey_delta(
        &[c_old.node_tokens[0].1.as_str()],
        false,
        &[c_new.node_tokens[0].1.as_str()],
        false,
    )
    .unwrap();
    assert_eq!(delta_hex.len(), 64);

    let sealed_cfg = MonarchBlindOracleConfig {
        oracle_only: true,
        blind_rps: 500.0,
        blind_burst: 1000.0,
        ..Default::default()
    };
    let srv =
        PhoenixOutboundServer::new_with_monarch(base_test_outbound_cfg("r255-api-key"), sealed_cfg)
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.serve_http(listener).await;
    });

    let (c, unseal1_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/unseal",
        Some("r255-api-key"),
        Some(&json!({"share_token": &*c_old.node_tokens[0].1}).to_string()),
    )
    .await;
    assert_eq!(c, 200);
    let u1: JsonValue = serde_json::from_str(&unseal1_body).unwrap();
    assert_eq!(u1["r255_enabled"], json!(true));
    let pk1_hex = u1["r255_pubkey_hex"].as_str().unwrap().to_string();
    assert_eq!(pk1_hex.len(), 64);

    let p_bytes = r255_hash_to_point("username", b"alice")
        .compress()
        .to_bytes();
    let p_hex = HEXLOWER.encode(&p_bytes);
    let eval_req = json!({"blinded_hex": p_hex}).to_string();

    let (c, eval1_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval-r255",
        Some("r255-api-key"),
        Some(&eval_req),
    )
    .await;
    assert_eq!(c, 200);
    let e1: JsonValue = serde_json::from_str(&eval1_body).unwrap();
    let z1: [u8; 32] = HEXLOWER
        .decode(e1["evaluated_hex"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let pk1: [u8; 32] = HEXLOWER
        .decode(pk1_hex.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let proof1 = R255DleqProof {
        c_le: HEXLOWER
            .decode(e1["dleq_proof"]["c_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap(),
        s_le: HEXLOWER
            .decode(e1["dleq_proof"]["s_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap(),
    };
    r255_verify_dleq_batch(&pk1, &[p_bytes], &[z1], &proof1).unwrap();

    let (c, _) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/unseal",
        Some("r255-api-key"),
        Some(
            &json!({
                "share_token": &*c_new.node_tokens[0].1,
                "promote_current_to_previous": true
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(c, 200);

    let (c, eval2_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval-r255",
        Some("r255-api-key"),
        Some(&eval_req),
    )
    .await;
    assert_eq!(c, 200);
    let e2: JsonValue = serde_json::from_str(&eval2_body).unwrap();
    let z2: [u8; 32] = HEXLOWER
        .decode(e2["evaluated_hex"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    assert_ne!(z1, z2);

    let delta_arr: [u8; 32] = HEXLOWER
        .decode(delta_hex.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let z1_rekeyed = r255_apply_rekey_delta(&z1, &delta_arr).unwrap();
    assert_eq!(z1_rekeyed, z2);

    let (c, eval_prev_body) = raw_http_call(
        addr,
        "POST",
        "/api/v1/blind/eval-r255",
        Some("r255-api-key"),
        Some(&json!({"blinded_hex": p_hex, "key_slot": "previous"}).to_string()),
    )
    .await;
    assert_eq!(c, 200);
    let ep: JsonValue = serde_json::from_str(&eval_prev_body).unwrap();
    assert_eq!(ep["evaluated_hex"], e1["evaluated_hex"]);
}

#[tokio::test]
async fn mta_outbound_netbird_mesh_admin_unseal_requires_opt_in_distinct_key_and_hmac() {
    use ::monarch::http::{ControlPeerKind, compute_http_hmac_sha256_hex};

    let oracle_key = "mta-outbound-oracle-key";
    let admin_key = "mta-outbound-distinct-admin-key";

    let make_srv = |ak: Option<&str>, allow_mesh: bool| {
        PhoenixOutboundServer::new_with_monarch(
            base_test_outbound_cfg(oracle_key),
            MonarchBlindOracleConfig {
                oracle_only: true,
                blind_rps: 500.0,
                blind_burst: 1000.0,
                ..Default::default()
            },
        )
        .unwrap()
        .with_monarch_admin_options_for_test(ak, allow_mesh)
    };

    let run_stream = |srv: Arc<PhoenixOutboundServer>, peer_kind: ControlPeerKind, req: String| async move {
        let (mut client, server) = tokio::io::duplex(8192);
        let h = tokio::spawn(async move {
            let _ = http_server::handle_http_stream(server, peer_kind, srv).await;
        });
        client.write_all(req.as_bytes()).await.unwrap();
        let _ = client.shutdown().await;
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let _ = h.await;
        String::from_utf8_lossy(&resp)
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap()
    };

    let signed_req = |path: &str, key: &str, nonce: &str, body: &str| {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let sig =
            compute_http_hmac_sha256_hex(key.as_bytes(), "POST", path, &ts, nonce, body.as_bytes());
        format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {key}\r\n\
             X-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
             X-Elektrine-Signature: {sig}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let unsigned_req = |path: &str, key: &str, body: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {key}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
    };

    let ceremony = generate_monarch_r255_ceremony(1, 1).unwrap();
    let unseal_body = json!({"share_token": &*ceremony.node_tokens[0].1}).to_string();

    // 1. Disabled by default: NetbirdMesh control request is rejected (401).
    let srv_default = make_srv(Some(admin_key), false);
    assert_eq!(
        run_stream(
            srv_default,
            ControlPeerKind::NetbirdMesh,
            signed_req(
                "/api/v1/blind/unseal",
                admin_key,
                "mta-mesh-0001",
                &unseal_body
            )
        )
        .await,
        401
    );

    // 2. Enabled, but admin_key == oracle_key: rejected (401).
    let srv_same = make_srv(Some(oracle_key), true);
    assert_eq!(
        run_stream(
            srv_same,
            ControlPeerKind::NetbirdMesh,
            signed_req(
                "/api/v1/blind/unseal",
                oracle_key,
                "mta-mesh-0002",
                &unseal_body
            )
        )
        .await,
        401
    );

    // 3. Enabled with distinct admin_key (even when global require_hmac = false):
    let srv_mesh = make_srv(Some(admin_key), true);
    // Unsigned NetBird mesh unseal is rejected (401) because HMAC is mandatory.
    assert_eq!(
        run_stream(
            Arc::clone(&srv_mesh),
            ControlPeerKind::NetbirdMesh,
            unsigned_req("/api/v1/blind/unseal", admin_key, &unseal_body)
        )
        .await,
        401
    );
    // Public/Remote IP is always rejected (403) even with valid signed admin_key.
    assert_eq!(
        run_stream(
            Arc::clone(&srv_mesh),
            ControlPeerKind::Remote,
            signed_req(
                "/api/v1/blind/unseal",
                admin_key,
                "mta-mesh-0003",
                &unseal_body
            )
        )
        .await,
        403
    );
    // Signed NetBird mesh unseal succeeds (200) and unseals the embedded oracle.
    let valid_unseal = signed_req(
        "/api/v1/blind/unseal",
        admin_key,
        "mta-mesh-0004",
        &unseal_body,
    );
    assert_eq!(
        run_stream(
            Arc::clone(&srv_mesh),
            ControlPeerKind::NetbirdMesh,
            valid_unseal.clone()
        )
        .await,
        200
    );
    assert!(srv_mesh.is_monarch_r255_configured());
    // Replaying the same signed mesh request is rejected (401).
    assert_eq!(
        run_stream(
            Arc::clone(&srv_mesh),
            ControlPeerKind::NetbirdMesh,
            valid_unseal
        )
        .await,
        401
    );
    // Signed NetBird mesh seal succeeds (200) and wipes RAM state.
    assert_eq!(
        run_stream(
            Arc::clone(&srv_mesh),
            ControlPeerKind::NetbirdMesh,
            signed_req("/api/v1/blind/seal", admin_key, "mta-mesh-0005", "{}")
        )
        .await,
        200
    );
    assert!(!srv_mesh.is_monarch_r255_configured());
}
