use super::*;

#[test]
fn parse_dkim_key_accepts_erlang_trailing_newlines() {
    let rsa_pem = generate_test_rsa_pem();
    let erlang_style_pem = format!("{}\n\n", rsa_pem.trim());
    let loaded = parse_loaded_dkim_key("evilempire.st", "default", erlang_style_pem.as_bytes())
        .expect("PKCS#1 PEM with trailing blank lines should parse");
    assert_eq!(loaded.domain, "evilempire.st");
    assert_eq!(loaded.selector, "default");
    assert!(loaded.dns_txt_value.starts_with("v=DKIM1; k=rsa; p="));
}

#[tokio::test]
async fn min_delay_ms_quantizes_dkim_date_to_utc_minute() {
    let srv = PhoenixOutboundServer::new(base_test_outbound_cfg("mon11-key")).unwrap();
    let rsa_pem = generate_test_rsa_pem();
    srv.upsert_dkim_domain("elektrine.com", "default", &rsa_pem)
        .await
        .unwrap();

    let delay_ms = 125_000u64;
    let expected_date = format_post_hold_quantized_utc_date(delay_ms);
    assert!(
        expected_date.ends_with(":00 +0000"),
        "quantized post-hold Date must zero seconds (:00 +0000), got: {expected_date}"
    );

    let structured_payload = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["bob@external.org"],
            "subject": "Post-Hold Date Quantization",
            "text_body": "No pre-hold click second leaked",
            "min_delay_ms": delay_ms,
        })
        .to_string()
        .into_bytes(),
    );
    let out_1 = srv
        .handle_send_payload_outcome(structured_payload)
        .await
        .expect("queued in RAM deferral ring");
    assert!(matches!(out_1, SendDispatchOutcome::DeferredInRam { .. }));

    let raw_pre_hold = b"From: alice@elektrine.com\r\n\
        To: bob@external.org\r\n\
        Date: Mon, 16 Nov 2026 10:14:37 +0000\r\n\
        Subject: Raw Post-Hold Date Rewrite\r\n\r\n\
        Held raw body\r\n";
    let raw_payload = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["carol@external.org"],
            "raw_base64": BASE64.encode(raw_pre_hold),
            "min_delay_ms": delay_ms,
        })
        .to_string()
        .into_bytes(),
    );
    let out_2 = srv
        .handle_send_payload_outcome(raw_payload)
        .await
        .expect("queued raw in RAM deferral ring");
    assert!(matches!(out_2, SendDispatchOutcome::DeferredInRam { .. }));

    let ring = srv.deferral_ring.lock().await;
    assert_eq!(ring.items.len(), 2);
    let cipher = XChaCha20Poly1305::new((&*ring.ring_key).into());
    for (idx, item) in ring.items.iter().enumerate() {
        let signed_bytes = cipher
            .decrypt((&item.nonce).into(), item.ciphertext.as_slice())
            .unwrap();
        let signed_str = String::from_utf8(signed_bytes).unwrap();
        assert!(
            signed_str.starts_with("DKIM-Signature: v=1; a=rsa-sha256;"),
            "item #{idx} must be DKIM-signed before entering RAM hold ring"
        );
        let date_val = extract_header_value(signed_str.as_bytes(), "date").unwrap();
        assert!(
            date_val.ends_with(":00 +0000"),
            "item #{idx} Date header leaked non-zero second: {date_val}"
        );
        assert!(
            !date_val.contains("10:14:37"),
            "item #{idx} leaked pre-hold Date second: {date_val}"
        );
    }
}

#[test]
fn has_existing_dkim_checks_exact_d_tag() {
    let spoofed_subject = b"DKIM-Signature: v=1; a=rsa-sha256; d=other.org; s=default; b=abc\r\n\
        Subject: check out d=elektrine.com;\r\n\r\nBody\r\n";
    assert!(!has_existing_dkim_for_domain(
        spoofed_subject,
        "elektrine.com"
    ));

    let spoofed_header_name = b"Subject: DKIM-Signature: v=1; d=elektrine.com;\r\n\r\nBody\r\n";
    assert!(!has_existing_dkim_for_domain(
        spoofed_header_name,
        "elektrine.com"
    ));

    let spoofed_domain = b"DKIM-Signature: v=1; a=rsa-sha256; d=elektrine.com.evil.org; s=default;\r\n\
        DKIM-Signature: v=1; a=rsa-sha256; d=sub.elektrine.com; id=elektrine.com; s=default;\r\n\r\nBody\r\n";
    assert!(!has_existing_dkim_for_domain(
        spoofed_domain,
        "elektrine.com"
    ));

    let folded_fake = b"X-Other: foo\r\n\tDKIM-Signature: v=1; d=elektrine.com;\r\n\r\nBody\r\n";
    assert!(!has_existing_dkim_for_domain(folded_fake, "elektrine.com"));

    let folded_real = b"From: alice@elektrine.com\r\n\
        DKIM-Signature: v=1; a=rsa-sha256;\r\n\
        \tc=relaxed/relaxed; D = ELEKTRINE.COM ; s=default; b=xyz\r\n\r\nBody\r\n";
    assert!(has_existing_dkim_for_domain(folded_real, "elektrine.com"));
    assert!(!has_existing_dkim_for_domain(folded_real, "other.org"));
}

#[tokio::test]
async fn primary_domain_dkim_protection_and_atomic_0600_persist() {
    let tmp_dkim =
        std::env::temp_dir().join(format!("elektrine-dkim-sync-test-{}", uuid::Uuid::new_v4()));
    let mut cfg = base_test_outbound_cfg("dkim-sync-api-key");
    cfg.dkim_dir = Some(tmp_dkim.clone());
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let srv_clone = Arc::clone(&srv);
    tokio::spawn(async move {
        let _ = srv_clone.serve_http(http_listener).await;
    });

    let (code, _) = raw_http_call(
        http_addr,
        "DELETE",
        "/api/v1/dkim/domains/elektrine.com",
        Some("dkim-sync-api-key"),
        None,
    )
    .await;
    assert_eq!(code, 403);
    let (code, _) = raw_http_call(
        http_addr,
        "DELETE",
        "/api/v1/dkim/domains/ELEKTRINE.COM",
        Some("dkim-sync-api-key"),
        None,
    )
    .await;
    assert_eq!(code, 403);

    let rsa_pem_1 = generate_test_rsa_pem();
    let rsa_pem_2 = generate_test_rsa_pem();
    let put_1 = json!({"selector": "default", "private_key": rsa_pem_1}).to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/elektrine.com",
        Some("dkim-sync-api-key"),
        Some(&put_1),
    )
    .await;
    assert_eq!(code, 200);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(tmp_dkim.join("elektrine.com/dkim.json")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/ELEKTRINE.COM",
        Some("dkim-sync-api-key"),
        Some(&put_1),
    )
    .await;
    assert_eq!(code, 200);

    let put_diff_key = json!({"selector": "default", "private_key": rsa_pem_2}).to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/elektrine.com",
        Some("dkim-sync-api-key"),
        Some(&put_diff_key),
    )
    .await;
    assert_eq!(code, 403);

    let put_diff_sel = json!({"selector": "other", "private_key": rsa_pem_1}).to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/ELEKTRINE.COM",
        Some("dkim-sync-api-key"),
        Some(&put_diff_sel),
    )
    .await;
    assert_eq!(code, 403);

    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/custom.example",
        Some("dkim-sync-api-key"),
        Some(&put_1),
    )
    .await;
    assert_eq!(code, 200);
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/custom.example",
        Some("dkim-sync-api-key"),
        Some(&put_diff_key),
    )
    .await;
    assert_eq!(code, 200);
    let (code, _) = raw_http_call(
        http_addr,
        "DELETE",
        "/api/v1/dkim/domains/custom.example",
        Some("dkim-sync-api-key"),
        None,
    )
    .await;
    assert_eq!(code, 200);

    let _ = fs::remove_dir_all(&tmp_dkim);
}

#[tokio::test]
async fn dkim_upsert_delete_never_diverges_ram_and_disk() {
    let tmp_dkim = std::env::temp_dir().join(format!(
        "elektrine-dkim-persist-test-{}",
        uuid::Uuid::new_v4()
    ));
    let mut cfg = base_test_outbound_cfg("dkim-persist-api-key");
    cfg.dkim_dir = Some(tmp_dkim.clone());
    let srv = PhoenixOutboundServer::new(cfg).unwrap();
    let rsa_pem = generate_test_rsa_pem();

    for _ in 0..80 {
        srv.upsert_dkim_domain("race.example", "default", &rsa_pem)
            .await
            .unwrap();

        let s1 = Arc::clone(&srv);
        let s2 = Arc::clone(&srv);
        let pem = rsa_pem.clone();
        let t_upsert = tokio::spawn(async move {
            let _ = s1.upsert_dkim_domain("race.example", "default", &pem).await;
        });
        let t_delete = tokio::spawn(async move {
            let _ = s2.delete_dkim_domain("race.example").await;
        });
        let _ = tokio::join!(t_upsert, t_delete);

        let in_ram = srv.get_dkim_domain("race.example").await.is_some();
        let disk_path = tmp_dkim.join("race.example").join("dkim.json");
        let on_disk = disk_path.exists();
        assert_eq!(
            in_ram, on_disk,
            "DKIM state divergence: in_ram={in_ram} vs on_disk={on_disk}"
        );
    }

    let _ = fs::remove_dir_all(&tmp_dkim);
}
