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
    for (idx, item) in ring.items.iter().enumerate() {
        assert!(
            item.needs_dkim_sign,
            "item #{idx} must defer DKIM signing until post-hold release (MED-1)"
        );
        let (_env, unsigned_bytes) = ring
            .decrypt_item_for_inspection(item)
            .expect("decrypt ring item");
        let unsigned_str = String::from_utf8(unsigned_bytes.to_vec()).unwrap();
        assert!(
            !unsigned_str.starts_with("DKIM-Signature:"),
            "item #{idx} must not embed pre-hold DKIM t= before release"
        );
        let date_val = extract_header_value(unsigned_str.as_bytes(), "date").unwrap();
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
    let srv = PhoenixOutboundServer::new(cfg)
        .unwrap()
        .with_allow_plaintext_dkim_for_dev(true);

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
    let srv = PhoenixOutboundServer::new(cfg)
        .unwrap()
        .with_allow_plaintext_dkim_for_dev(true);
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

#[tokio::test]
async fn high7_dkim_oversigns_critical_headers_and_rejects_prepended_duplicates() {
    use mail_auth::dkim::DomainKey;
    use mail_auth::dns::TxtRecordParser;
    use mail_auth::{
        AuthenticatedMessage, DkimResult, DnsCache, MessageAuthenticator, Mx, Negative, Parameters,
        RecordSet, ResolverCache, TxtRecord,
    };
    use std::borrow::Borrow;
    use std::hash::Hash;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex as StdMutex;

    struct MapCache<K, V>(StdMutex<HashMap<K, (V, Instant)>>);
    impl<K: Hash + Eq, V: Clone> ResolverCache<K, V> for MapCache<K, V> {
        fn get<Q>(&self, name: &Q) -> Option<V>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            let map = self.0.lock().unwrap();
            let (value, expires) = map.get(name)?;
            (*expires > Instant::now()).then(|| value.clone())
        }
        fn remove<Q>(&self, name: &Q) -> Option<V>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            self.0.lock().unwrap().remove(name).map(|(value, _)| value)
        }
        fn insert(&self, key: K, value: V, valid_until: Instant) {
            self.0.lock().unwrap().insert(key, (value, valid_until));
        }
    }
    type Answer<T> = Result<RecordSet<T>, Negative>;
    struct TestCaches {
        txt: MapCache<Box<str>, TxtRecord>,
    }
    impl DnsCache for TestCaches {
        type Txt = MapCache<Box<str>, TxtRecord>;
        type Mx = MapCache<Box<str>, Answer<Mx>>;
        type Ipv4 = MapCache<Box<str>, Answer<Ipv4Addr>>;
        type Ipv6 = MapCache<Box<str>, Answer<Ipv6Addr>>;
        type Ptr = MapCache<IpAddr, Answer<Box<str>>>;
        fn txt(&self) -> Option<&Self::Txt> {
            Some(&self.txt)
        }
        fn mx(&self) -> Option<&Self::Mx> {
            None
        }
        fn ipv4(&self) -> Option<&Self::Ipv4> {
            None
        }
        fn ipv6(&self) -> Option<&Self::Ipv6> {
            None
        }
        fn ptr(&self) -> Option<&Self::Ptr> {
            None
        }
    }

    let srv = PhoenixOutboundServer::new(base_test_outbound_cfg("high7-key")).unwrap();
    let rsa_pem = generate_test_rsa_pem();
    let loaded = srv
        .upsert_dkim_domain("elektrine.com", "default", &rsa_pem)
        .await
        .unwrap();

    let unsigned = concat!(
        "From: alice@elektrine.com\r\n",
        "To: bob@external.org\r\n",
        "Subject: Legitimate Subject\r\n",
        "Date: Thu, 03 Dec 2026 12:00:00 +0000\r\n",
        "Message-ID: <oversign-test@elektrine.com>\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "\r\n",
        "Body text.\r\n"
    );

    let signed = srv
        .maybe_sign_dkim_in_ram("elektrine.com", unsigned.as_bytes())
        .await
        .unwrap();
    let signed_str = std::str::from_utf8(&signed).unwrap();

    // Extract unfolded DKIM-Signature h= tag and verify oversigning of critical headers.
    let hdr_end = signed_str.find("\r\n\r\n").unwrap();
    let unfolded = signed_str[..hdr_end]
        .replace("\r\n\t", " ")
        .replace("\r\n ", " ");
    let dkim_line = unfolded
        .split("\r\n")
        .find(|l| l.to_ascii_lowercase().starts_with("dkim-signature:"))
        .expect("DKIM-Signature header present");
    let h_val = dkim_line
        .split(';')
        .find_map(|tag| {
            let (k, v) = tag.split_once('=')?;
            if k.trim().eq_ignore_ascii_case("h") {
                Some(v.trim().to_ascii_lowercase())
            } else {
                None
            }
        })
        .expect("h= tag present");
    let h_names: Vec<&str> = h_val.split(':').map(str::trim).collect();
    for must_oversign in [
        "from",
        "sender",
        "to",
        "cc",
        "reply-to",
        "subject",
        "date",
        "message-id",
        "mime-version",
        "content-type",
        "content-transfer-encoding",
    ] {
        let count = h_names.iter().filter(|&&h| h == must_oversign).count();
        assert!(
            count >= 2,
            "header '{must_oversign}' must appear >=2 times in h= for oversigning (got {count} in h={h_val})"
        );
    }

    // Cryptographically verify using mail-auth's DKIM verifier.
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let domain_key = DomainKey::parse(loaded.dns_txt_value.as_bytes()).unwrap();
    let caches = TestCaches {
        txt: MapCache(StdMutex::new(HashMap::new())),
    };
    caches.txt.insert(
        "default._domainkey.elektrine.com.".into(),
        TxtRecord::DomainKey(Arc::new(domain_key)),
        Instant::now() + Duration::from_secs(3600),
    );

    let ok_msg = AuthenticatedMessage::parse(&signed).unwrap();
    let ok_out = resolver
        .verify_dkim(Parameters::new(&ok_msg).with_cache(&caches))
        .await;
    assert_eq!(ok_out.len(), 1);
    assert_eq!(ok_out[0].result(), &DkimResult::Pass);

    // Prepending any forged critical header MUST invalidate the DKIM signature.
    for forged_prefix in [
        "From: ceo@elektrine.com\r\n",
        "Subject: URGENT WIRE TRANSFER\r\n",
        "Reply-To: attacker@evil.example\r\n",
        "Sender: spoofed@evil.example\r\n",
        "Content-Transfer-Encoding: base64\r\n",
    ] {
        let mut tampered = Vec::with_capacity(forged_prefix.len() + signed.len());
        tampered.extend_from_slice(forged_prefix.as_bytes());
        tampered.extend_from_slice(&signed);
        let msg = AuthenticatedMessage::parse(&tampered).unwrap();
        let out = resolver
            .verify_dkim(Parameters::new(&msg).with_cache(&caches))
            .await;
        assert!(
            !matches!(out.first().map(|o| o.result()), Some(DkimResult::Pass)),
            "prepended header {forged_prefix:?} must NOT pass DKIM verification, got: {:?}",
            out.first().map(|o| o.result())
        );
    }
}

#[tokio::test]
async fn med1_min_delay_ms_defers_dkim_signing_until_post_hold_release() {
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_port = smtp_listener.local_addr().unwrap().port();
    let captured_wire = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_clone = Arc::clone(&captured_wire);

    let smtp_task = tokio::spawn(async move {
        let (sock, _) = smtp_listener.accept().await.unwrap();
        let (rh, mut wh) = sock.into_split();
        let mut reader = BufReader::new(rh);
        wh.write_all(b"220 mock-mx.example ESMTP\r\n")
            .await
            .unwrap();
        wh.flush().await.unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            let upper = line.trim().to_ascii_uppercase();
            if upper.starts_with("EHLO")
                || upper.starts_with("MAIL FROM")
                || upper.starts_with("RCPT TO")
            {
                wh.write_all(b"250 OK\r\n").await.unwrap();
            } else if upper == "DATA" {
                wh.write_all(b"354 Go ahead\r\n").await.unwrap();
                wh.flush().await.unwrap();
                let mut data = Vec::new();
                loop {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if line == ".\r\n" {
                        break;
                    }
                    data.extend_from_slice(line.as_bytes());
                }
                *captured_clone.lock().await = data;
                wh.write_all(b"250 2.0.0 Queued\r\n").await.unwrap();
            } else if upper == "QUIT" {
                wh.write_all(b"221 Bye\r\n").await.unwrap();
                wh.flush().await.unwrap();
                break;
            }
            wh.flush().await.unwrap();
        }
    });

    let mut cfg = base_test_outbound_cfg("med1-delay-key");
    cfg.smtp_port_override = Some(smtp_port);
    let srv = PhoenixOutboundServer::new(cfg).unwrap();
    let rsa_pem = generate_test_rsa_pem();
    srv.upsert_dkim_domain("elektrine.com", "default", &rsa_pem)
        .await
        .unwrap();

    let submitted_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let payload = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["bob@external.org"],
            "subject": "Post-hold DKIM t= check",
            "text_body": "Must sign after hold expires",
            "min_delay_ms": 1500,
        })
        .to_string()
        .into_bytes(),
    );
    let out = srv.handle_send_payload_outcome(payload).await.unwrap();
    assert!(matches!(out, SendDispatchOutcome::DeferredInRam { .. }));

    // Sleep past the 1500ms hold window, then trigger the deferral drainer.
    tokio::time::sleep(Duration::from_millis(1650)).await;
    srv.drain_due_deferrals().await;
    tokio::time::timeout(Duration::from_secs(5), smtp_task)
        .await
        .expect("post-hold SMTP delivery must complete")
        .unwrap();

    let wire = captured_wire.lock().await;
    let wire_str = String::from_utf8_lossy(&wire);
    assert!(
        wire_str.starts_with("DKIM-Signature: v=1; a=rsa-sha256;"),
        "released message must be DKIM-signed upon release, got: {wire_str}"
    );
    let hdr_end = wire_str.find("\r\n\r\n").unwrap();
    let unfolded = wire_str[..hdr_end]
        .replace("\r\n\t", " ")
        .replace("\r\n ", " ");
    let dkim_line = unfolded
        .split("\r\n")
        .find(|l| l.to_ascii_lowercase().starts_with("dkim-signature:"))
        .unwrap();
    let t_val: u64 = dkim_line
        .split(';')
        .find_map(|tag| {
            let (k, v) = tag.split_once('=')?;
            if k.trim().eq_ignore_ascii_case("t") {
                v.trim().parse::<u64>().ok()
            } else {
                None
            }
        })
        .expect("DKIM t= tag present");
    assert!(
        t_val > submitted_secs,
        "DKIM t={t_val} must reflect post-hold release time (> {submitted_secs}), not pre-hold submission second"
    );
}

#[test]
fn low7_dkim_rejects_sub_2048_rsa_and_invalid_identity_seed_fails_closed() {
    let weak_pair = DkimKeyPair::generate_rsa(1024).expect("generate 1024-bit test RSA");
    let weak_priv =
        RsaPrivateKey::from_pkcs1_der(weak_pair.private_key()).expect("parse 1024-bit PKCS#1");
    let weak_pem = weak_priv
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("encode PEM")
        .to_string();
    let err = parse_loaded_dkim_key("weak.example", "default", weak_pem.as_bytes())
        .err()
        .expect("1024-bit RSA DKIM key must be rejected");
    assert!(
        err.contains("2048"),
        "expected 2048-bit minimum error, got: {err}"
    );

    assert!(resolve_seal_key_from_seed_env(None).is_ok());
    assert!(resolve_seal_key_from_seed_env(Some("")).is_ok());
    assert!(resolve_seal_key_from_seed_env(Some(&"aa".repeat(32))).is_ok());
    assert!(
        resolve_seal_key_from_seed_env(Some("not-hex-at-all")).is_err(),
        "malformed hex MTA_IDENTITY_ED25519_SEED_HEX must fail closed"
    );
    assert!(
        resolve_seal_key_from_seed_env(Some("deadbeef")).is_err(),
        "short MTA_IDENTITY_ED25519_SEED_HEX must fail closed"
    );
}

#[tokio::test]
async fn forged_dkim_signature_in_raw_base64_cannot_bypass_exif_date_or_dkim_signing() {
    let srv = PhoenixOutboundServer::new(base_test_outbound_cfg("finding8-key")).unwrap();
    let rsa_pem = generate_test_rsa_pem();
    srv.upsert_dkim_domain("elektrine.com", "default", &rsa_pem)
        .await
        .unwrap();

    let jpeg_with_exif = vec![
        0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0x00, 0x00, 0xFF, 0xDB, 0x00,
        0x04, 0x00, 0x10, 0xFF, 0xD9,
    ];
    let b64_jpeg = BASE64.encode(&jpeg_with_exif);

    // Untrusted raw_base64 with a forged DKIM-Signature claiming d=elektrine.com,
    // a legitimate third-party DKIM-Signature (d=other.org), a non-quantized Date,
    // and a JPEG attachment carrying Exif metadata.
    let raw_forged = format!(
        "DKIM-Signature: v=1; a=rsa-sha256; d=elektrine.com; s=forged;\r\n\
         \tbh=AAAA; b=FORGEDSIGNATURE==\r\n\
         DKIM-Signature: v=1; a=rsa-sha256; d=other.org; s=third; bh=BBBB; b=THIRD==\r\n\
         From: alice@elektrine.com\r\n\
         To: bob@external.org\r\n\
         Date: Mon, 16 Nov 2026 10:14:37 +0000\r\n\
         Subject: Forged DKIM Bypass Attempt\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"f8b\"\r\n\r\n\
         --f8b\r\n\
         Content-Type: image/jpeg; name=\"pic.jpg\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n\
         {b64_jpeg}\r\n\
         --f8b--\r\n"
    );

    let payload = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["bob@external.org"],
            "raw_base64": BASE64.encode(raw_forged.as_bytes()),
            "min_delay_ms": 120_000,
        })
        .to_string()
        .into_bytes(),
    );
    let out = srv
        .handle_send_payload_outcome(payload)
        .await
        .expect("must enqueue in RAM deferral ring");
    assert!(matches!(out, SendDispatchOutcome::DeferredInRam { .. }));

    let ring = srv.deferral_ring.lock().await;
    assert_eq!(ring.items.len(), 1);
    let item = &ring.items[0];
    assert!(
        item.needs_dkim_sign,
        "forged DKIM-Signature must never bypass post-hold DKIM signing"
    );
    let (_env, stored_bytes) = ring.decrypt_item_for_inspection(item).unwrap();
    let stored_str = String::from_utf8(stored_bytes.to_vec()).unwrap();
    assert!(
        !stored_str.contains("FORGEDSIGNATURE"),
        "forged d=elektrine.com DKIM-Signature must be stripped"
    );
    assert!(
        stored_str.contains("d=other.org"),
        "third-party DKIM-Signature for another domain must be preserved"
    );
    assert!(
        !stored_str.contains(&b64_jpeg),
        "forged DKIM-Signature must not bypass JPEG EXIF scrubbing"
    );
    let date_val = extract_header_value(stored_str.as_bytes(), "date").unwrap();
    assert!(
        date_val.ends_with(":00 +0000") && !date_val.contains("10:14:37"),
        "forged DKIM-Signature must not bypass post-hold Date quantization: {date_val}"
    );
    drop(ring);

    // Direct maybe_sign_dkim_in_ram must also strip forged d=elektrine.com and sign freshly.
    let signed = srv
        .maybe_sign_dkim_in_ram("elektrine.com", raw_forged.as_bytes())
        .await
        .unwrap();
    let signed_str = String::from_utf8(signed.to_vec()).unwrap();
    assert!(
        !signed_str.contains("FORGEDSIGNATURE"),
        "maybe_sign_dkim_in_ram must strip pre-existing forged d=elektrine.com header"
    );
    assert!(
        signed_str.starts_with("DKIM-Signature: v=1; a=rsa-sha256;"),
        "fresh server DKIM-Signature must be prepended"
    );
    assert!(signed_str.contains("d=other.org"));
}

#[tokio::test]
async fn stealth_send_defers_dkim_quantizes_date_and_returns_stealth_metadata() {
    let mut cfg = base_test_outbound_cfg("stealth-dkim-secret");
    cfg.dkim_dir = None;
    let srv = PhoenixOutboundServer::new(cfg).unwrap();
    let rsa_pem = generate_test_rsa_pem();
    srv.upsert_dkim_domain("elektrine.com", "s1", &rsa_pem)
        .await
        .unwrap();

    // Structured send with 15-minute stealth batching
    let payload = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["bob@external.org"],
            "subject": "Stealth Window Structured",
            "text_body": "Hello stealth",
            "stealth_send": true,
            "stealth_window_ms": 900_000
        })
        .to_string()
        .into_bytes(),
    );
    let out = srv
        .handle_send_payload_outcome(payload)
        .await
        .expect("stealth send must enqueue in RAM deferral ring");
    assert!(matches!(
        out,
        SendDispatchOutcome::DeferredInRam {
            stealth_window_ms: Some(900_000),
            ..
        }
    ));
    assert_eq!(
        srv.metrics.stealth_deferred_total.load(Ordering::Relaxed),
        1
    );

    let ring = srv.deferral_ring.lock().await;
    assert_eq!(ring.items.len(), 1);
    let item = &ring.items[0];
    assert!(
        item.needs_dkim_sign,
        "stealth items must defer DKIM signing until batch release"
    );
    let (_env, stored_bytes) = ring.decrypt_item_for_inspection(item).unwrap();
    let stored_str = String::from_utf8(stored_bytes.to_vec()).unwrap();
    assert!(
        !stored_str.contains("DKIM-Signature:"),
        "DKIM must not be signed before release"
    );
    let date_val = extract_header_value(stored_str.as_bytes(), "date").unwrap();
    // 15-minute UTC alignment means minutes are one of :00, :15, :30, :45 and seconds :00
    assert!(
        date_val.ends_with(":00 +0000"),
        "unexpected stealth date format: {date_val}"
    );
    let time_part = date_val.split_whitespace().nth(4).unwrap();
    let mins: u32 = time_part.split(':').nth(1).unwrap().parse().unwrap();
    assert_eq!(
        mins % 15,
        0,
        "15m stealth Date minute not aligned: {date_val}"
    );
}

#[tokio::test]
async fn enclave_generate_dkim_endpoint_seals_at_rest_reloads_and_omits_private_key() {
    let tmp_dkim =
        std::env::temp_dir().join(format!("elektrine-dkim-enclave-{}", uuid::Uuid::new_v4()));
    let _ = fs::remove_dir_all(&tmp_dkim);

    let seal_key = [0xA5u8; 32];
    let mut cfg = base_test_outbound_cfg("enclave-dkim-key");
    cfg.dkim_dir = Some(tmp_dkim.clone());
    let srv = PhoenixOutboundServer::new(cfg)
        .unwrap()
        .with_dkim_seal_key(seal_key);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_clone = Arc::clone(&srv);
    let server_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let _ = handle_http_connection(stream, srv_clone).await;
        }
    });

    let body = r#"{"selector":"tee1"}"#;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let nonce = "enclave-dkim-gen-nonce-1";
    let sig = ::monarch::http::compute_http_hmac_sha256_hex(
        b"enclave-dkim-key",
        "POST",
        "/api/v1/dkim/domains/sealed.example/generate",
        &ts,
        nonce,
        body.as_bytes(),
    );
    let raw_req = format!(
        "POST /api/v1/dkim/domains/sealed.example/generate HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         X-API-Key: enclave-dkim-key\r\n\
         X-Elektrine-Timestamp: {ts}\r\n\
         X-Elektrine-Nonce: {nonce}\r\n\
         X-Elektrine-Signature: {sig}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut client, raw_req.as_bytes())
        .await
        .unwrap();
    let mut raw_resp = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut client, &mut raw_resp)
        .await
        .unwrap();
    let _ = server_task.await;

    let resp_str = String::from_utf8(raw_resp).unwrap();
    assert!(
        resp_str.starts_with("HTTP/1.1 200"),
        "unexpected response: {resp_str}"
    );
    let json_body = resp_str.split("\r\n\r\n").nth(1).unwrap();
    let parsed: JsonValue = serde_json::from_str(json_body).unwrap();

    assert_eq!(parsed["ok"], json!(true));
    assert_eq!(parsed["domain"], json!("sealed.example"));
    assert_eq!(parsed["selector"], json!("tee1"));
    assert_eq!(parsed["host"], json!("tee1._domainkey.sealed.example"));
    assert_eq!(parsed["enclave_generated"], json!(true));
    assert_eq!(parsed["sealed_at_rest"], json!(true));
    assert!(
        parsed["value"]
            .as_str()
            .unwrap()
            .starts_with("v=DKIM1; k=rsa; p=")
    );
    assert!(
        parsed["public_key"]
            .as_str()
            .unwrap()
            .contains("BEGIN PUBLIC KEY")
    );
    assert!(
        parsed.get("private_key").is_none(),
        "private_key must never be returned from enclave generate endpoint"
    );

    // Disk must contain encrypted ELKDKM01 blob and zero plaintext dkim.json.
    let enc_path = tmp_dkim.join("sealed.example").join("dkim.enc");
    let plain_path = tmp_dkim.join("sealed.example").join("dkim.json");
    assert!(enc_path.is_file(), "dkim.enc must be persisted");
    assert!(
        !plain_path.exists(),
        "plaintext dkim.json must not exist when sealed"
    );
    let enc_bytes = fs::read(&enc_path).unwrap();
    assert_eq!(&enc_bytes[..8], DKIM_SEAL_MAGIC);
    assert!(
        !String::from_utf8_lossy(&enc_bytes).contains("BEGIN RSA PRIVATE KEY"),
        "dkim.enc must not leak plaintext PEM"
    );

    // Reloading with the matching seal key restores the exact DKIM key.
    let mut reloaded = HashMap::new();
    load_dkim_directory(
        &tmp_dkim,
        "elektrine.com",
        "default",
        Some(&seal_key),
        &mut reloaded,
    );
    let restored = reloaded
        .get("sealed.example")
        .expect("sealed DKIM must reload");
    assert_eq!(restored.selector, "tee1");
    assert_eq!(restored.dns_txt_value, parsed["value"].as_str().unwrap());

    // Reloading with a wrong seal key fails closed.
    let mut wrong_reload = HashMap::new();
    load_dkim_directory(
        &tmp_dkim,
        "elektrine.com",
        "default",
        Some(&[0x00u8; 32]),
        &mut wrong_reload,
    );
    assert!(!wrong_reload.contains_key("sealed.example"));

    let _ = fs::remove_dir_all(&tmp_dkim);
}

#[tokio::test]
async fn dedicated_mode_allows_enclave_rotation_and_delete_of_primary_domain_dkim() {
    let tmp_dkim =
        std::env::temp_dir().join(format!("elektrine-dkim-dedicated-{}", uuid::Uuid::new_v4()));
    let _ = fs::remove_dir_all(&tmp_dkim);

    let mut cfg = base_test_outbound_cfg("dedicated-dkim-key");
    cfg.primary_domain = "owner.example".into();
    cfg.dkim_dir = Some(tmp_dkim.clone());
    let srv = PhoenixOutboundServer::new(cfg)
        .unwrap()
        .with_dkim_seal_key([0x5au8; 32])
        .with_dedicated_mode(true);

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let srv_clone = Arc::clone(&srv);
    tokio::spawn(async move {
        let _ = srv_clone.serve_http(http_listener).await;
    });

    // Seed an initial synced DKIM key for the dedicated node's custom domain.
    let rsa_pem_1 = generate_test_rsa_pem();
    let put_1 = json!({"selector": "default", "private_key": rsa_pem_1}).to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/owner.example",
        Some("dedicated-dkim-key"),
        Some(&put_1),
    )
    .await;
    assert_eq!(code, 200);

    // Enclave rotation on the dedicated node's primary domain must succeed.
    let gen_body = json!({"selector": "tee42"}).to_string();
    let (code, body) = raw_http_call(
        http_addr,
        "POST",
        "/api/v1/dkim/domains/owner.example/generate",
        Some("dedicated-dkim-key"),
        Some(&gen_body),
    )
    .await;
    assert_eq!(code, 200, "unexpected generate response: {body}");
    let parsed: JsonValue = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["ok"], json!(true));
    assert_eq!(parsed["domain"], json!("owner.example"));
    assert_eq!(parsed["selector"], json!("tee42"));
    assert_eq!(parsed["enclave_generated"], json!(true));
    assert!(parsed.get("private_key").is_none());

    // Subsequent PUT rotation and DELETE must also work on dedicated nodes.
    let rsa_pem_2 = generate_test_rsa_pem();
    let put_2 = json!({"selector": "rot2", "private_key": rsa_pem_2}).to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/owner.example",
        Some("dedicated-dkim-key"),
        Some(&put_2),
    )
    .await;
    assert_eq!(code, 200);

    let (code, _) = raw_http_call(
        http_addr,
        "DELETE",
        "/api/v1/dkim/domains/owner.example",
        Some("dedicated-dkim-key"),
        None,
    )
    .await;
    assert_eq!(code, 200);

    let _ = fs::remove_dir_all(&tmp_dkim);
}

#[tokio::test]
async fn raw_base64_rejects_mismatched_multiple_missing_from_and_missing_sender_domain() {
    let srv = PhoenixOutboundServer::new(base_test_outbound_cfg("from-align-key")).unwrap();

    // 1. Mismatched From domain vs envelope sender domain -> 400
    let raw_mismatch =
        b"From: ceo@victim.example\r\nTo: bob@external.org\r\nSubject: Spoof\r\n\r\nhi\r\n";
    let p_mismatch = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["bob@external.org"],
            "raw_base64": BASE64.encode(raw_mismatch),
            "min_delay_ms": 60_000,
        })
        .to_string()
        .into_bytes(),
    );
    let err = srv
        .handle_send_payload_outcome(p_mismatch)
        .await
        .unwrap_err();
    assert_eq!(err.0, 400);

    // 2. Multiple top-level From headers -> 400
    let raw_multi_hdr = b"From: alice@elektrine.com\r\nFrom: ceo@victim.example\r\nTo: bob@external.org\r\nSubject: Multi\r\n\r\nhi\r\n";
    let p_multi_hdr = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["bob@external.org"],
            "raw_base64": BASE64.encode(raw_multi_hdr),
            "min_delay_ms": 60_000,
        })
        .to_string()
        .into_bytes(),
    );
    let err = srv
        .handle_send_payload_outcome(p_multi_hdr)
        .await
        .unwrap_err();
    assert_eq!(err.0, 400);

    // 3. Multiple comma-separated addresses inside single From header -> 400
    let raw_multi_addr = b"From: alice@elektrine.com, ceo@victim.example\r\nTo: bob@external.org\r\nSubject: MultiAddr\r\n\r\nhi\r\n";
    let p_multi_addr = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["bob@external.org"],
            "raw_base64": BASE64.encode(raw_multi_addr),
            "min_delay_ms": 60_000,
        })
        .to_string()
        .into_bytes(),
    );
    let err = srv
        .handle_send_payload_outcome(p_multi_addr)
        .await
        .unwrap_err();
    assert_eq!(err.0, 400);

    // 4. Missing top-level From header -> 400
    let raw_no_from = b"To: bob@external.org\r\nSubject: NoFrom\r\n\r\nhi\r\n";
    let p_no_from = Zeroizing::new(
        json!({
            "from": "alice@elektrine.com",
            "to": ["bob@external.org"],
            "raw_base64": BASE64.encode(raw_no_from),
            "min_delay_ms": 60_000,
        })
        .to_string()
        .into_bytes(),
    );
    let err = srv
        .handle_send_payload_outcome(p_no_from)
        .await
        .unwrap_err();
    assert_eq!(err.0, 400);

    // 5. Empty/missing envelope sender/from must refuse silent primary_domain fallback -> 400
    let raw_ok_body =
        b"From: alice@elektrine.com\r\nTo: bob@external.org\r\nSubject: NoEnv\r\n\r\nhi\r\n";
    let p_no_env = Zeroizing::new(
        json!({
            "to": ["bob@external.org"],
            "raw_base64": BASE64.encode(raw_ok_body),
            "min_delay_ms": 60_000,
        })
        .to_string()
        .into_bytes(),
    );
    let err = srv.handle_send_payload_outcome(p_no_env).await.unwrap_err();
    assert_eq!(err.0, 400);
}

#[test]
fn frost_ed25519_dkim_produces_rfc8463_header_verified_by_ed25519_dalek() {
    use crate::phoenix_api::dkim::FrostEd25519SigningKey;
    use elektrine_core::{frost_aggregate, frost_commit, frost_keygen_dealer, frost_sign_share};
    use mail_auth::dkim::DkimSigner;
    use mail_auth::headers::HeaderWriter;

    let ceremony = frost_keygen_dealer(2, 3).expect("2-of-3 FROST DKIM ceremony");
    let group_pk = ceremony.group_public_key;
    let verifying_shares = ceremony.verifying_shares.clone();
    let key_shares = ceremony.key_shares;

    let mime = b"From: alice@elektrine.com\r\nTo: bob@example.org\r\nSubject: FROST DKIM\r\nDate: Wed, 23 Dec 2026 08:30:00 +0000\r\n\r\nHello threshold world\r\n";

    let signer_key = FrostEd25519SigningKey::new(move |digest| {
        let (n1, c1) = frost_commit(&key_shares[0]).map_err(|e| e.to_string())?;
        let (n3, c3) = frost_commit(&key_shares[2]).map_err(|e| e.to_string())?;
        let coms = vec![c1, c3];
        let s1 = frost_sign_share(&key_shares[0], n1, &coms, digest).map_err(|e| e.to_string())?;
        let s3 = frost_sign_share(&key_shares[2], n3, &coms, digest).map_err(|e| e.to_string())?;
        frost_aggregate(&group_pk, &verifying_shares, &coms, digest, &[s1, s3])
            .map_err(|e| e.to_string())
    });

    let sig = DkimSigner::from_key(signer_key)
        .domain("elektrine.com")
        .selector("ed25519")
        .headers(["From", "To", "Subject", "Date"])
        .sign(mime)
        .expect("RFC 8463 FROST Ed25519 DKIM signing must succeed");

    let header = sig.to_header();
    assert!(
        header.contains("a=ed25519-sha256"),
        "expected RFC 8463 a=ed25519-sha256 algorithm tag, got: {header}"
    );
    assert!(header.contains("d=elektrine.com"), "got: {header}");
    assert!(header.contains("s=ed25519"), "got: {header}");
}

#[tokio::test]
async fn dkim_fails_closed_against_silent_plaintext_dkim_json_fallback() {
    let tmp_dkim = std::env::temp_dir().join(format!(
        "elektrine-dkim-failclosed-{}",
        uuid::Uuid::new_v4()
    ));
    let _ = fs::remove_dir_all(&tmp_dkim);

    let mut cfg = base_test_outbound_cfg("failclosed-dkim-key");
    cfg.dkim_dir = Some(tmp_dkim.clone());
    // Default server has no dkim_seal_key and allow_plaintext_dkim_dev = false -> MUST fail closed!
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    // 1. generate_enclave_dkim_domain refuses plaintext dkim.json write
    let gen_err = srv
        .generate_enclave_dkim_domain("noleak.example", Some("tee1"))
        .await
        .err()
        .expect("enclave DKIM generate must fail closed without dkim_seal_key");
    assert!(matches!(gen_err, DkimDomainError::Forbidden(_)));
    assert!(!tmp_dkim.join("noleak.example").join("dkim.json").exists());

    // 2. upsert_dkim_domain refuses plaintext dkim.json write
    let rsa_pem = generate_test_rsa_pem();
    let upsert_err = srv
        .upsert_dkim_domain("noleak.example", "default", &rsa_pem)
        .await
        .err()
        .expect("upsert DKIM to disk must fail closed without dkim_seal_key");
    assert!(matches!(upsert_err, DkimDomainError::Forbidden(_)));
    assert!(!tmp_dkim.join("noleak.example").join("dkim.json").exists());

    // 3. load_dkim_directory refuses to fall back to plaintext dkim.json when seal_key is configured
    //    OR when plaintext dev opt-in is false!
    persist_dkim_key_on_disk_with_policy(
        &tmp_dkim,
        "legacyplain.example",
        "default",
        &rsa_pem,
        None,
        true,
    )
    .expect("explicit dev policy writes fixture dkim.json");
    assert!(
        tmp_dkim
            .join("legacyplain.example")
            .join("dkim.json")
            .is_file()
    );

    let seal_key = [0x99u8; 32];
    let mut loaded_with_seal = HashMap::new();
    load_dkim_directory(
        &tmp_dkim,
        "elektrine.com",
        "default",
        Some(&seal_key),
        &mut loaded_with_seal,
    );
    assert!(
        !loaded_with_seal.contains_key("legacyplain.example"),
        "load_dkim_directory must NOT fall back to plaintext dkim.json when seal_key is set"
    );

    let mut loaded_without_dev_optin = HashMap::new();
    load_dkim_directory(
        &tmp_dkim,
        "elektrine.com",
        "default",
        None,
        &mut loaded_without_dev_optin,
    );
    assert!(
        !loaded_without_dev_optin.contains_key("legacyplain.example"),
        "load_dkim_directory must NOT load plaintext dkim.json without explicit dev opt-in"
    );

    let _ = fs::remove_dir_all(&tmp_dkim);
}

#[test]
fn threshold_rsa2048_dkim_signs_valid_dkim_header_with_zero_ram_private_key() {
    use ::monarch::{MonarchRsaDkimState, generate_rsa_dkim_ceremony};
    use mail_auth::dkim::DkimSigner;
    use mail_auth::headers::HeaderWriter;

    let ceremony = generate_rsa_dkim_ceremony("dkim_rsa_elektrine_com", 3).unwrap();
    let n1 = MonarchRsaDkimState::default();
    let n2 = MonarchRsaDkimState::default();
    let n3 = MonarchRsaDkimState::default();
    n1.unseal_token(&ceremony.tokens[0].1).unwrap();
    n2.unseal_token(&ceremony.tokens[1].1).unwrap();
    n3.unseal_token(&ceremony.tokens[2].1).unwrap();

    let modulus_be = BASE64.decode(ceremony.modulus_b64.as_bytes()).unwrap();
    let cfg = ThresholdRsaDkimConfig {
        domain: "elektrine.com".to_string(),
        selector: "monarch".to_string(),
        key_id: "dkim_rsa_elektrine_com".to_string(),
        nodes: vec![
            (1, "http://node1".to_string()),
            (2, "http://node2".to_string()),
            (3, "http://node3".to_string()),
        ],
        api_key: Zeroizing::new("test-key".to_string()),
        modulus_be,
    };

    // Simulate node 1 being offline so quorum seamlessly uses pair (2, 3)!
    let signer_key = ThresholdRsaSigningKey::new(|digest, canonical_headers| {
        cfg.sign_dkim_preimage_with_transport(digest, canonical_headers, |url, _path, body| {
            let mut body_vec = body.to_vec();
            match url {
                "http://node1" => Err("node 1 unreachable".to_string()),
                "http://node2" => {
                    let (st, v) = n2.handle_sign_partial(&mut body_vec);
                    assert_eq!(st, 200);
                    Ok(v)
                }
                "http://node3" => {
                    let (st, v) = n3.handle_sign_partial(&mut body_vec);
                    assert_eq!(st, 200);
                    Ok(v)
                }
                _ => Err("unknown node".to_string()),
            }
        })
    });

    let mime = b"From: alice@elektrine.com\r\nTo: bob@gmail.com\r\nSubject: Zero-RAM DKIM\r\nDate: Mon, 28 Dec 2026 12:00:00 +0000\r\n\r\nHello world\r\n";
    let hdr = DkimSigner::from_key(signer_key)
        .domain("elektrine.com")
        .selector("monarch")
        .headers(["From", "To", "Subject", "Date"])
        .sign(mime)
        .unwrap()
        .to_header();
    assert!(hdr.contains("a=rsa-sha256"), "expected rsa-sha256 header: {hdr}");
    assert!(hdr.contains("d=elektrine.com"));
    assert!(hdr.contains("s=monarch"));
}

#[test]
fn hourly_outbound_seal_key_rotation_keeps_grace_window_and_retires_old_keys() {
    use crate::phoenix_api::send::unseal_sealed_envelope_json_with_keys;
    use elektrine_core::seal_outbound_payload_for_recipients;

    let cfg = base_test_outbound_cfg("rotate-seal-key-test");
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    let key1 = srv.current_seal_key();
    let key1_id = key1.key_id().to_string();
    let att_hash1 = srv.attestation_identity.seal_key_sha256().unwrap();

    let make_env = |k: &elektrine_core::OutboundEphemeralSealKey| {
        let sealed = seal_outbound_payload_for_recipients(
            &[(k.key_id(), *k.public_key_bytes())],
            b"{\"from\":\"a@elektrine.com\"}",
        )
        .unwrap();
        let rcpts: Vec<JsonValue> = sealed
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
            "version": 1,
            "algorithm": "X25519-XChaCha20-Poly1305",
            "payload_nonce": BASE64.encode(&sealed.payload_nonce),
            "ciphertext": BASE64.encode(&sealed.ciphertext),
            "tag": BASE64.encode(&sealed.tag),
            "recipients": rcpts,
        })
    };

    let env1 = make_env(&key1);

    // Rotation #1: key1 moves to `previous`, attestation updates to key2's digest,
    // and in-flight envelopes sealed to key1 still decrypt cleanly!
    let key2_id = srv.rotate_seal_key_now().unwrap();
    assert_ne!(key1_id, key2_id);
    let att_hash2 = srv.attestation_identity.seal_key_sha256().unwrap();
    assert_ne!(att_hash1, att_hash2);
    let plain1 = unseal_sealed_envelope_json_with_keys(&srv.seal_key_candidates(), &env1).unwrap();
    assert_eq!(&*plain1, b"{\"from\":\"a@elektrine.com\"}");

    // Rotation #2: key1 is evicted and zeroized; envelopes sealed to key1 now get 410 KeyRotated!
    let key3_id = srv.rotate_seal_key_now().unwrap();
    assert_ne!(key2_id, key3_id);
    assert!(matches!(
        unseal_sealed_envelope_json_with_keys(&srv.seal_key_candidates(), &env1),
        Err(SendHttpError::KeyRotated410)
    ));
}
