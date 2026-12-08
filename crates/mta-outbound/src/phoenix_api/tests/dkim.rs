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
    assert_eq!(srv.metrics.stealth_deferred_total.load(Ordering::Relaxed), 1);

    let ring = srv.deferral_ring.lock().await;
    assert_eq!(ring.items.len(), 1);
    let item = &ring.items[0];
    assert!(item.needs_dkim_sign, "stealth items must defer DKIM signing until batch release");
    let (_env, stored_bytes) = ring.decrypt_item_for_inspection(item).unwrap();
    let stored_str = String::from_utf8(stored_bytes.to_vec()).unwrap();
    assert!(!stored_str.contains("DKIM-Signature:"), "DKIM must not be signed before release");
    let date_val = extract_header_value(stored_str.as_bytes(), "date").unwrap();
    // 15-minute UTC alignment means minutes are one of :00, :15, :30, :45 and seconds :00
    assert!(date_val.ends_with(":00 +0000"), "unexpected stealth date format: {date_val}");
    let time_part = date_val.split_whitespace().nth(4).unwrap();
    let mins: u32 = time_part.split(':').nth(1).unwrap().parse().unwrap();
    assert_eq!(mins % 15, 0, "15m stealth Date minute not aligned: {date_val}");
}

#[test]
fn ephemeral_dkim_selector_validation_enforces_daily_pattern() {
    assert!(is_valid_ephemeral_dkim_selector("d20261208"));
    assert!(is_valid_ephemeral_dkim_selector("d20261208-r2"));
    assert!(is_valid_ephemeral_dkim_selector("d20261208-r12"));
    assert!(is_valid_ephemeral_dkim_selector("d20260101-r0"));

    assert!(!is_valid_ephemeral_dkim_selector(""));
    assert!(!is_valid_ephemeral_dkim_selector("default"));
    assert!(!is_valid_ephemeral_dkim_selector("s1"));
    assert!(!is_valid_ephemeral_dkim_selector("d2026120"));
    assert!(!is_valid_ephemeral_dkim_selector("d202612080"));
    assert!(!is_valid_ephemeral_dkim_selector("D20261208"));
    assert!(!is_valid_ephemeral_dkim_selector("x20261208"));
    assert!(!is_valid_ephemeral_dkim_selector("d20261208-"));
    assert!(!is_valid_ephemeral_dkim_selector("d20261208-r"));
    assert!(!is_valid_ephemeral_dkim_selector("d20261208-x2"));
    assert!(!is_valid_ephemeral_dkim_selector("d20261208-r2a"));
    assert!(!is_valid_ephemeral_dkim_selector("d20261208_r2"));
}

#[tokio::test]
async fn ephemeral_dkim_rotation_rotates_and_zeroizes_old_key_in_ram() {
    let tmp_dkim = std::env::temp_dir().join(format!(
        "elektrine-ephemeral-dkim-test-{}",
        uuid::Uuid::new_v4()
    ));
    let mut cfg = base_test_outbound_cfg("ephemeral-dkim-api-key");
    cfg.dkim_dir = Some(tmp_dkim.clone());
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let srv_clone = Arc::clone(&srv);
    tokio::spawn(async move {
        let _ = srv_clone.serve_http(http_listener).await;
    });

    let rsa_pem_1 = generate_test_rsa_pem();
    let rsa_pem_2 = generate_test_rsa_pem();
    let rsa_pem_3 = generate_test_rsa_pem();

    // Invalid (non-daily) selector with ephemeral_rotation: true must fail with 422.
    let bad_sel_put = json!({
        "selector": "default",
        "private_key": rsa_pem_1,
        "ephemeral_rotation": true,
    })
    .to_string();
    let (code, body) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/deniable.example",
        Some("ephemeral-dkim-api-key"),
        Some(&bad_sel_put),
    )
    .await;
    assert_eq!(code, 422, "expected 422 for non-daily selector, got: {body}");

    // Day 1 ephemeral key install
    let day1_put = json!({
        "selector": "d20261208",
        "private_key": rsa_pem_1,
        "ephemeral_rotation": true,
    })
    .to_string();
    let (code, body) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/deniable.example",
        Some("ephemeral-dkim-api-key"),
        Some(&day1_put),
    )
    .await;
    assert_eq!(code, 200, "day1 put failed: {body}");
    let day1_json: JsonValue = serde_json::from_str(&body).unwrap();
    assert_eq!(day1_json["selector"], "d20261208");
    assert_eq!(day1_json["ephemeral_rotation"], true);

    let key1_arc = srv
        .get_dkim_domain("deniable.example")
        .await
        .expect("day1 key loaded");
    assert!(!key1_arc.is_zeroized());

    // Day 2 rotation: replaces in-RAM + persisted key and zeroizes key1 in RAM.
    let day2_put = json!({
        "selector": "d20261209",
        "private_key": rsa_pem_2,
        "ephemeral_rotation": true,
    })
    .to_string();
    let (code, body) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/deniable.example",
        Some("ephemeral-dkim-api-key"),
        Some(&day2_put),
    )
    .await;
    assert_eq!(code, 200, "day2 rotation failed: {body}");

    // Old Arc must be explicitly zeroized immediately upon replacement!
    assert!(
        key1_arc.is_zeroized(),
        "old LoadedDomainDkim private key must be zeroized in RAM on rotation"
    );
    assert!(
        key1_arc
            .sign_dkim_header(&["From"], b"From: a@deniable.example\r\n\r\nhi\r\n")
            .is_err(),
        "zeroized old key must refuse to sign"
    );

    let key2_arc = srv
        .get_dkim_domain("deniable.example")
        .await
        .expect("day2 key loaded");
    assert_eq!(key2_arc.selector, "d20261209");
    assert!(!key2_arc.is_zeroized());

    // Outbound signing must use the rotated daily selector.
    let signed = srv
        .maybe_sign_dkim_in_ram(
            "deniable.example",
            b"From: alice@deniable.example\r\nTo: bob@other.org\r\nSubject: Hi\r\n\r\nBody\r\n",
        )
        .await
        .unwrap();
    let signed_str = String::from_utf8(signed.to_vec()).unwrap();
    assert!(
        signed_str.contains("s=d20261209;"),
        "expected rotated selector in DKIM-Signature, got: {signed_str}"
    );

    // Same-day re-rotation (-r2) also succeeds and zeroizes key2.
    let rev2_put = json!({
        "selector": "d20261209-r2",
        "private_key": rsa_pem_3,
        "ephemeral_rotation": true,
    })
    .to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/deniable.example",
        Some("ephemeral-dkim-api-key"),
        Some(&rev2_put),
    )
    .await;
    assert_eq!(code, 200);
    assert!(key2_arc.is_zeroized());

    // Disk persistence reflects latest rotated selector and 0600 mode.
    let persisted: PersistedDkimJson =
        serde_json::from_slice(&fs::read(tmp_dkim.join("deniable.example/dkim.json")).unwrap())
            .unwrap();
    assert_eq!(persisted.selector, "d20261209-r2");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(tmp_dkim.join("deniable.example/dkim.json")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    // Deleting a custom domain also zeroizes its active key in RAM.
    let key3_arc = srv.get_dkim_domain("deniable.example").await.unwrap();
    assert!(!key3_arc.is_zeroized());
    let (code, _) = raw_http_call(
        http_addr,
        "DELETE",
        "/api/v1/dkim/domains/deniable.example",
        Some("ephemeral-dkim-api-key"),
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert!(key3_arc.is_zeroized());

    let _ = fs::remove_dir_all(&tmp_dkim);
}

#[tokio::test]
async fn primary_domain_ephemeral_rotation_requires_explicit_opt_in_and_keeps_delete_blocked() {
    let rsa_pem_1 = generate_test_rsa_pem();
    let rsa_pem_2 = generate_test_rsa_pem();
    let rsa_pem_3 = generate_test_rsa_pem();

    // 1. Default config (allow_primary_ephemeral_dkim_rotation = false):
    //    even ephemeral_rotation: true with a daily selector must be forbidden for primary_domain.
    let srv_locked = PhoenixOutboundServer::new(base_test_outbound_cfg("prim-locked-key")).unwrap();
    srv_locked
        .upsert_dkim_domain("elektrine.com", "default", &rsa_pem_1)
        .await
        .unwrap();
    let locked_err = srv_locked
        .upsert_dkim_domain_with_options("elektrine.com", "d20261208", &rsa_pem_2, true)
        .await;
    assert!(matches!(locked_err, Err(DkimDomainError::Forbidden(_))));

    // 2. Explicitly opted-in config (allow_primary_ephemeral_dkim_rotation = true):
    let mut cfg = base_test_outbound_cfg("prim-allowed-key");
    cfg.allow_primary_ephemeral_dkim_rotation = true;
    let srv = PhoenixOutboundServer::new(cfg).unwrap();

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let srv_clone = Arc::clone(&srv);
    tokio::spawn(async move {
        let _ = srv_clone.serve_http(http_listener).await;
    });

    // Initial primary key
    let init_put = json!({"selector": "default", "private_key": rsa_pem_1}).to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/elektrine.com",
        Some("prim-allowed-key"),
        Some(&init_put),
    )
    .await;
    assert_eq!(code, 200);
    let old_primary_arc = srv.get_dkim_domain("elektrine.com").await.unwrap();

    // Unauthorized non-ephemeral overwrite is STILL 403 Forbidden.
    let overwrite_put = json!({"selector": "default", "private_key": rsa_pem_2}).to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/elektrine.com",
        Some("prim-allowed-key"),
        Some(&overwrite_put),
    )
    .await;
    assert_eq!(code, 403);
    assert!(!old_primary_arc.is_zeroized());

    // Ephemeral rotation with non-daily selector is 422 Invalid.
    let bad_ephemeral = json!({
        "selector": "evil",
        "private_key": rsa_pem_2,
        "ephemeral_rotation": true,
    })
    .to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/elektrine.com",
        Some("prim-allowed-key"),
        Some(&bad_ephemeral),
    )
    .await;
    assert_eq!(code, 422);

    // Ephemeral rotation with valid daily selector succeeds and zeroizes old key!
    let valid_ephemeral = json!({
        "selector": "d20261208",
        "private_key": rsa_pem_2,
        "ephemeral_rotation": true,
    })
    .to_string();
    let (code, body) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/elektrine.com",
        Some("prim-allowed-key"),
        Some(&valid_ephemeral),
    )
    .await;
    assert_eq!(code, 200, "primary ephemeral rotation failed: {body}");
    assert!(old_primary_arc.is_zeroized());

    let active_arc = srv.get_dkim_domain("elektrine.com").await.unwrap();
    assert_eq!(active_arc.selector, "d20261208");

    // Rotate again to next day
    let day2_ephemeral = json!({
        "selector": "d20261209",
        "private_key": rsa_pem_3,
        "ephemeral_rotation": true,
    })
    .to_string();
    let (code, _) = raw_http_call(
        http_addr,
        "PUT",
        "/api/v1/dkim/domains/elektrine.com",
        Some("prim-allowed-key"),
        Some(&day2_ephemeral),
    )
    .await;
    assert_eq!(code, 200);
    assert!(active_arc.is_zeroized());

    // DELETE of primary domain is STILL 403 Forbidden.
    let (code, _) = raw_http_call(
        http_addr,
        "DELETE",
        "/api/v1/dkim/domains/elektrine.com",
        Some("prim-allowed-key"),
        None,
    )
    .await;
    assert_eq!(code, 403);
}
