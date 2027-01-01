use super::*;

#[tokio::test]
async fn edge_seals_hybrid_v4_rsa_v2_and_plain_compat() {
    use elektrine_core::{
        MasterVaultKey, generate_rsa_2048_spki_keypair, unseal_mailbox_hybrid_v4,
        unseal_mailbox_rsa_v2,
    };

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(3).unwrap();
    let (pq_pk, pq_sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let pq_x25519_b64 = BASE64.encode(&pq_pk.x25519_pk);
    let pq_mlkem_b64 = BASE64.encode(pq_pk.mlkem768_ek.as_slice());

    let (rsa_sk, rsa_spki_pem) = generate_rsa_2048_spki_keypair().unwrap();

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::<(String, JsonValue)>::new()));
    let captured_srv = Arc::clone(&captured);
    let pq_x25519_srv = pq_x25519_b64.clone();
    let pq_mlkem_srv = pq_mlkem_b64.clone();
    let rsa_pem_srv = rsa_spki_pem.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let cap = Arc::clone(&captured_srv);
            let pq_x = pq_x25519_srv.clone();
            let pq_m = pq_mlkem_srv.clone();
            let rsa_p = rsa_pem_srv.clone();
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
                let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
                let body_json: JsonValue = serde_json::from_slice(&body_bytes).unwrap_or_default();

                if req_line.starts_with("POST /api/mta/verify-recipient") {
                    let email = body_json["email"].as_str().unwrap_or("");
                    let email_lower = email.to_ascii_lowercase();
                    let resp_val = match email_lower.as_str() {
                        "pq@elektrine.com" => json!({
                            "exists": true,
                            "email": email,
                            "edge_seal": {
                                "suite": "hybrid_x25519_mlkem768_xchacha20",
                                "version": 4,
                                "epoch": 3,
                                "x25519_pub": pq_x,
                                "mlkem768_ek": pq_m,
                                "kt_proof": {"tree_size": 42}
                            }
                        }),
                        "rsa@elektrine.com" => json!({
                            "exists": true,
                            "email": email,
                            "edge_seal": {
                                "suite": "rsa_oaep_sha256_aes256gcm",
                                "version": 2,
                                "rsa_spki_pem": rsa_p,
                                "kt_proof": null
                            }
                        }),
                        "plain@elektrine.com" => json!({
                            "exists": true,
                            "email": email
                        }),
                        _ => json!({"exists": false}),
                    };
                    let resp_s = resp_val.to_string();
                    let code = if resp_val["exists"].as_bool() == Some(true) {
                        "200 OK"
                    } else {
                        "404 Not Found"
                    };
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_s}",
                                resp_s.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                } else if req_line.starts_with("POST /api/mta/inbound") {
                    cap.lock().await.push((body_str, body_json));
                    let resp_s = r#"{"status":"success","message_id":1}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_s}",
                                resp_s.len()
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

    let large_secret_text = format!("TOP-SECRET-BODY-MARKER {}\r\n", "Q".repeat(68_000));
    let secret_subject = "Ultra Confidential Acquisition Plan";
    let secret_filename = "merger-blueprint.pdf";
    let secret_pdf_bytes = b"%PDF-1.7 SECRET MERGER TERMS\n";
    let mime_data = format!(
        "From: Spoofed CEO <ceo@elektrine.com>\r\n\
To: Team <pq@elektrine.com>\r\n\
Cc: Legal <legal@example.org>\r\n\
X-Originating-IP: [198.51.100.77]\r\n\
X-Forwarded-For: 203.0.113.88,\r\n\t10.0.0.1\r\n\
X-Real-IP: 203.0.113.89\r\n\
X-Client-IP: 203.0.113.90\r\n\
Subject: {secret_subject}\r\n\
Message-ID: <secret-msg-999@example.org>\r\n\
In-Reply-To: <parent-msg-888@example.org>\r\n\
References: <root-msg-777@example.org>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"edgebnd\"\r\n\r\n\
--edgebnd\r\n\
Content-Type: multipart/alternative; boundary=\"altbnd\"\r\n\r\n\
--altbnd\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\n\
{large_secret_text}\
--altbnd\r\n\
Content-Type: text/html; charset=utf-8\r\n\r\n\
<p>TOP-SECRET-HTML-MARKER</p>\r\n\
--altbnd--\r\n\
--edgebnd\r\n\
Content-Type: application/pdf; name=\"{secret_filename}\"\r\n\
Content-Disposition: attachment; filename=\"{secret_filename}\";\r\n\
Content-ID: <cid-blueprint-1>\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
{}\r\n\
--edgebnd--\r\n.\r\n",
        BASE64.encode(secret_pdf_bytes)
    );

    let mut client = TcpStream::connect(smtp_addr).await.unwrap();
    let (cr, mut cw) = client.split();
    let mut creader = BufReader::new(cr);
    let mut line = String::new();
    creader.read_line(&mut line).await.unwrap();

    for cmd in [
        "EHLO sender.example.org\r\n",
        "MAIL FROM:<whistleblower@example.org>\r\n",
        "RCPT TO:<pq@elektrine.com>\r\n",
        "RCPT TO:<rsa@elektrine.com>\r\n",
        "RCPT TO:<plain@elektrine.com>\r\n",
    ] {
        cw.write_all(cmd.as_bytes()).await.unwrap();
        loop {
            line.clear();
            creader.read_line(&mut line).await.unwrap();
            assert!(
                line.starts_with("250"),
                "unexpected reply for {cmd}: {line}"
            );
            if !line.starts_with("250-") {
                break;
            }
        }
    }

    cw.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354"));

    cw.write_all(mime_data.as_bytes()).await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250"), "DATA failed: {line}");

    cw.write_all(b"QUIT\r\n").await.unwrap();

    let posts = captured.lock().await;
    assert_eq!(posts.len(), 3);

    let (pq_raw_json, pq_post) = &posts[0];
    assert_eq!(pq_post["mta_edge_sealed"], json!(true));
    assert_eq!(pq_post["rcpt_to"], json!("pq@elektrine.com"));
    assert_eq!(pq_post["to"], json!("pq@elektrine.com"));
    assert_eq!(pq_post["from"], json!("Encrypted sender"));
    assert_eq!(pq_post["subject"], json!("Encrypted message"));
    assert_eq!(pq_post["spf"], json!("none"));
    assert_eq!(pq_post["from_domain_local_unauthenticated"], json!(true));
    assert_eq!(pq_post["has_multiple_from_headers"], json!(false));

    for forbidden_key in [
        "raw_base64",
        "cc",
        "message_id",
        "in_reply_to",
        "references",
        "headers",
        "auth_user",
        "mail_from",
    ] {
        assert!(
            pq_post.get(forbidden_key).is_none(),
            "edge-sealed post leaked forbidden field {forbidden_key}"
        );
    }
    assert_eq!(
        pq_post["sender_origin_hash"].as_str().unwrap().len(),
        64,
        "expected 32-byte BLAKE3 sender_origin_hash hex"
    );
    for secret_substr in [
        "TOP-SECRET-BODY-MARKER",
        "TOP-SECRET-HTML-MARKER",
        secret_subject,
        secret_filename,
        "secret-msg-999",
        "legal@example.org",
        "whistleblower@example.org",
        "198.51.100.77",
        "203.0.113.88",
        "203.0.113.89",
        "203.0.113.90",
    ] {
        assert!(
            !pq_raw_json.contains(secret_substr),
            "edge-sealed JSON leaked plaintext substring {secret_substr}"
        );
    }

    let pq_msg_blob = BASE64
        .decode(
            pq_post["client_encrypted_payload"]["blob"]
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    assert!(
        pq_msg_blob.len() > BODY_BLOB_LEN,
        "expected >64 KiB Padmé-grown blob, got {}",
        pq_msg_blob.len()
    );
    let pq_msg_plain = unseal_mailbox_hybrid_v4(&pq_sk, &pq_msg_blob, "message").unwrap();
    let pq_msg_inner: JsonValue = serde_json::from_slice(&pq_msg_plain).unwrap();
    assert_eq!(pq_msg_inner["subject"], json!(secret_subject));
    assert_eq!(pq_msg_inner["cc"], json!("Legal <legal@example.org>"));
    assert_eq!(pq_msg_inner["bcc"], JsonValue::Null);
    assert!(
        pq_msg_inner["text_body"]
            .as_str()
            .unwrap()
            .starts_with("TOP-SECRET-BODY-MARKER")
    );
    assert_eq!(
        pq_msg_inner["html_body"],
        json!("<p>TOP-SECRET-HTML-MARKER</p>")
    );
    assert_eq!(
        pq_msg_inner["elektrine"],
        json!({"purpose": "elektrine-private-mailbox", "version": 4, "kind": "message"})
    );
    assert_eq!(
        pq_msg_inner["attachments"][0]["filename"],
        json!(secret_filename)
    );
    let decoded_sealed_raw = String::from_utf8(
        BASE64
            .decode(
                pq_msg_inner["raw_source_base64"]
                    .as_str()
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap(),
    )
    .unwrap();
    for stripped_ip_hdr in [
        "198.51.100.77",
        "203.0.113.88",
        "10.0.0.1",
        "203.0.113.89",
        "203.0.113.90",
        "X-Originating-IP",
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Client-IP",
    ] {
        assert!(
            !decoded_sealed_raw.contains(stripped_ip_hdr),
            "sealed raw_source_base64 leaked IP header '{stripped_ip_hdr}'"
        );
    }

    let pq_prev_blob = BASE64
        .decode(
            pq_post["client_encrypted_preview"]["blob"]
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(pq_prev_blob.len(), HEADER_BLOB_LEN);
    let pq_prev_plain = unseal_mailbox_hybrid_v4(&pq_sk, &pq_prev_blob, "preview").unwrap();
    let pq_prev_inner: JsonValue = serde_json::from_slice(&pq_prev_plain).unwrap();
    assert_eq!(pq_prev_inner["subject"], json!(secret_subject));
    assert!(
        pq_prev_inner["snippet"]
            .as_str()
            .unwrap()
            .starts_with("TOP-SECRET-BODY-MARKER")
    );
    assert!(pq_prev_inner["snippet"].as_str().unwrap().chars().count() <= 200);

    let pq_att_outer = &pq_post["attachments"]["attachment_0"];
    assert_eq!(pq_att_outer["filename"], json!("Encrypted attachment"));
    assert_eq!(
        pq_att_outer["content_type"],
        json!("application/octet-stream")
    );
    assert_eq!(pq_att_outer["private_encrypted"], json!(true));
    let pq_att_blob = BASE64
        .decode(
            pq_att_outer["private_encrypted_payload"]["blob"]
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(pq_att_blob.len(), BODY_BLOB_LEN);
    let pq_att_plain = unseal_mailbox_hybrid_v4(&pq_sk, &pq_att_blob, "attachment").unwrap();
    let pq_att_inner: JsonValue = serde_json::from_slice(&pq_att_plain).unwrap();
    assert_eq!(pq_att_inner["filename"], json!(secret_filename));
    assert_eq!(pq_att_inner["content_id"], json!("cid-blueprint-1"));
    assert_eq!(
        BASE64
            .decode(pq_att_inner["data"].as_str().unwrap().as_bytes())
            .unwrap(),
        secret_pdf_bytes
    );

    let (rsa_raw_json, rsa_post) = &posts[1];
    assert_eq!(rsa_post["mta_edge_sealed"], json!(true));
    assert_eq!(rsa_post["rcpt_to"], json!("rsa@elektrine.com"));
    assert!(!rsa_raw_json.contains(secret_subject));
    assert!(!rsa_raw_json.contains(secret_filename));
    assert!(rsa_post.get("raw_base64").is_none());

    let open_v2 = |env: &JsonValue, expected_kind: &str| -> JsonValue {
        assert_eq!(env["version"], json!(2));
        assert_eq!(env["content_algorithm"], json!("AES-256-GCM"));
        assert_eq!(env["key_algorithm"], json!("RSA-OAEP-SHA256"));
        let aad_str = format!(
            "{{\"content_algorithm\":\"AES-256-GCM\",\"key_algorithm\":\"RSA-OAEP-SHA256\",\"kind\":\"{expected_kind}\",\"purpose\":\"elektrine-private-mailbox\",\"version\":2}}"
        );
        let ek = BASE64
            .decode(env["encrypted_key"].as_str().unwrap().as_bytes())
            .unwrap();
        let iv_vec = BASE64
            .decode(env["iv"].as_str().unwrap().as_bytes())
            .unwrap();
        let iv: [u8; 12] = iv_vec.try_into().unwrap();
        let ct = BASE64
            .decode(env["ciphertext"].as_str().unwrap().as_bytes())
            .unwrap();
        let tag_vec = BASE64
            .decode(env["tag"].as_str().unwrap().as_bytes())
            .unwrap();
        let tag: [u8; 16] = tag_vec.try_into().unwrap();
        let plain =
            unseal_mailbox_rsa_v2(&rsa_sk, &ek, &iv, &ct, &tag, aad_str.as_bytes()).unwrap();
        assert_eq!(plain.len(), padme_length(plain.len(), 512));
        serde_json::from_slice(&plain).unwrap()
    };

    let rsa_msg_inner = open_v2(&rsa_post["client_encrypted_payload"], "message");
    assert_eq!(rsa_msg_inner["subject"], json!(secret_subject));
    assert_eq!(rsa_msg_inner["elektrine"]["version"], json!(2));
    assert_eq!(rsa_msg_inner["elektrine"]["kind"], json!("message"));

    let rsa_prev_inner = open_v2(&rsa_post["client_encrypted_preview"], "preview");
    assert_eq!(rsa_prev_inner["subject"], json!(secret_subject));

    let rsa_att_inner = open_v2(
        &rsa_post["attachments"]["attachment_0"]["private_encrypted_payload"],
        "attachment",
    );
    assert_eq!(rsa_att_inner["filename"], json!(secret_filename));
    assert_eq!(
        BASE64
            .decode(rsa_att_inner["data"].as_str().unwrap().as_bytes())
            .unwrap(),
        secret_pdf_bytes
    );

    let (_, plain_post) = &posts[2];
    assert!(plain_post.get("mta_edge_sealed").is_none());
    assert_eq!(plain_post["rcpt_to"], json!("plain@elektrine.com"));
    assert_eq!(plain_post["subject"], json!(secret_subject));
    assert!(plain_post["raw_base64"].as_str().is_some());
}

#[test]
fn phoenix_bridge_decodes_rfc2047_headers_before_sealing() {
    let raw_mime = b"From: =?UTF-8?B?R29vZ2xl?= <noreply@google.com>\r\n\
To: user@elektrine.com\r\n\
Subject: =?UTF-8?Q?Reactivate_Business_Starter=3A_Save_90=25_and_secure_you?=\r\n \
=?UTF-8?Q?r_data_before_it=E2=80=99s_deleted?=\r\n\r\n\
Body text.\r\n";
    let hosted = HashSet::new();
    let parsed =
        parse_rfc5322_for_phoenix_with_policy(raw_mime, false, "mx.elektrine.com", &hosted);
    assert_eq!(parsed.from.as_deref(), Some("Google <noreply@google.com>"));
    assert_eq!(
        parsed.subject.as_deref(),
        Some(
            "Reactivate Business Starter: Save 90% and secure your data before it\u{2019}s deleted"
        )
    );
}

#[test]
fn preserves_and_decodes_reply_to_in_inbound_payloads() {
    use elektrine_core::{MasterVaultKey, unseal_mailbox_hybrid_v4};

    let raw_mime = b"From: No Reply <noreply@example.org>\r\n\
Reply-To: =?UTF-8?Q?Support_Desk?= <support@example.org>\r\n\
To: user@elektrine.com\r\n\
Subject: Ticket update\r\n\r\n\
Please reply to this ticket.\r\n";
    let hosted = HashSet::new();
    let parsed = parse_rfc5322_for_phoenix_with_policy(raw_mime, true, "mx.elektrine.com", &hosted);
    assert_eq!(
        parsed.from.as_deref(),
        Some("No Reply <noreply@example.org>")
    );
    assert_eq!(
        parsed.reply_to.as_deref(),
        Some("Support Desk <support@example.org>")
    );
    assert_eq!(
        parsed.headers_map.get("Reply-To").and_then(|v| v.as_str()),
        Some("=?UTF-8?Q?Support_Desk?= <support@example.org>")
    );

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pq_pk, pq_sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let edge_seal = EdgeSealConfig::HybridPqV4 {
        epoch,
        x25519_pub: pq_pk.x25519_pk,
        mlkem768_ek: Box::new(pq_pk.mlkem768_ek),
        kt_proof: None,
    };
    let raw_b64 = BASE64.encode(raw_mime);
    let sealed = seal_parsed_mime_for_recipient_inner(
        &edge_seal,
        &parsed,
        "noreply@example.org",
        "user@elektrine.com",
        &raw_b64,
        None,
        false,
    )
    .unwrap();

    let msg_blob = BASE64
        .decode(
            sealed.client_encrypted_payload["blob"]
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    let msg_plain = unseal_mailbox_hybrid_v4(&pq_sk, &msg_blob, "message").unwrap();
    let msg_inner: JsonValue = serde_json::from_slice(&msg_plain).unwrap();
    assert_eq!(
        msg_inner["reply_to"],
        json!("Support Desk <support@example.org>")
    );
    assert_eq!(msg_inner["from"], json!("No Reply <noreply@example.org>"));
}

#[test]
fn rfc2047_from_spoof_detected_and_undecoded() {
    let mut hosted = HashSet::new();
    hosted.insert("elektrine.com".into());

    // Bare RFC 2047 encoded security@elektrine.com must remain undecoded AND trigger spoof flag
    let raw_bare_spoof = b"From: =?utf-8?B?c2VjdXJpdHlAZWxla3RyaW5lLmNvbQ==?=\r\n\
To: victim@elektrine.com\r\n\
Subject: Spoof\r\n\r\n\
Body\r\n";
    let parsed_bare =
        parse_rfc5322_for_phoenix_with_policy(raw_bare_spoof, true, "mx.elektrine.com", &hosted);
    assert_eq!(
        parsed_bare.from.as_deref(),
        Some("=?utf-8?B?c2VjdXJpdHlAZWxla3RyaW5lLmNvbQ==?="),
        "addr-spec must never be RFC 2047 decoded"
    );
    assert!(compute_from_domain_local_unauthenticated(
        true,
        &parsed_bare,
        "attacker@evil.example",
        &hosted,
        &FilterVerdict::default(),
    ));

    // Encoded display-name injecting <ceo@elektrine.com>, must be quoted AND trigger spoof flag
    let raw_display_inject =
        b"From: =?UTF-8?B?Q0VPIDxjZW9AZWxla3RyaW5lLmNvbT4s?= <attacker@evil.example>\r\n\
To: victim@elektrine.com\r\n\
Subject: Spoof 2\r\n\r\n\
Body\r\n";
    let parsed_inject = parse_rfc5322_for_phoenix_with_policy(
        raw_display_inject,
        true,
        "mx.elektrine.com",
        &hosted,
    );
    assert_eq!(
        parsed_inject.from.as_deref(),
        Some("\"CEO <ceo@elektrine.com>,\" <attacker@evil.example>")
    );
    assert!(compute_from_domain_local_unauthenticated(
        true,
        &parsed_inject,
        "attacker@evil.example",
        &hosted,
        &FilterVerdict::default(),
    ));
}

#[test]
fn kt_enforces_freshness_monotonicity_epoch_subaddress_and_default_edge_seal() {
    use ed25519_dalek::{Signer, SigningKey};

    let kt_signing = SigningKey::from_bytes(&[0x43u8; 32]);
    let kt_verifying = kt_signing.verifying_key();

    // require_edge_seal defaults to false even when kt_verify_pubkey is configured
    // so forwarding and non-private-storage recipients are not 451-rejected, while
    // strict E2EE-only deployments can opt in via with_require_edge_seal(true).
    let cfg = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        "http://127.0.0.1:9".into(),
        "k".into(),
        None,
        None,
        false,
        HashSet::new(),
    )
    .unwrap()
    .with_kt_verify_pubkey(kt_verifying);
    assert!(
        !cfg.require_edge_seal,
        "require_edge_seal must default to false so forwarding and plaintext mailboxes work alongside KT-verified edge_seal"
    );
    let strict_cfg = cfg.clone().with_require_edge_seal(true);
    assert!(strict_cfg.require_edge_seal);

    let x25519_pub = [0x11u8; X25519_KEY_LEN];
    let mlkem768_ek = Box::new([0x22u8; MLKEM768_EK_LEN]);
    let mut combined = Vec::with_capacity(X25519_KEY_LEN + MLKEM768_EK_LEN);
    combined.extend_from_slice(&x25519_pub);
    combined.extend_from_slice(mlkem768_ek.as_slice());
    let fp_bytes = elektrine_core::sha256_bytes(&combined);

    let base_email = "alice@elektrine.com";
    let addr_hash = elektrine_core::sha256_bytes(format!("elektrine-kt:{base_email}").as_bytes());
    let now_ms = current_unix_ms();

    let make_proof = |tree_size: u64, ts_ms: u64, epoch_field: Option<u8>, leaf_ver: u8| {
        let mut leaf = Vec::new();
        leaf.push(leaf_ver);
        leaf.extend_from_slice(&addr_hash);
        leaf.push(3u8);
        if leaf_ver == 2 {
            leaf.push(epoch_field.unwrap_or(1));
        }
        leaf.push(fp_bytes.len() as u8);
        leaf.extend_from_slice(&fp_bytes);
        leaf.extend_from_slice(&ts_ms.to_be_bytes());

        let mut leaf_in = Vec::with_capacity(1 + leaf.len());
        leaf_in.push(0x00);
        leaf_in.extend_from_slice(&leaf);
        let root = elektrine_core::sha256_bytes(&leaf_in);

        let mut sth_msg = Vec::new();
        sth_msg.extend_from_slice(b"elektrine-kt-head-v1");
        sth_msg.extend_from_slice(&tree_size.to_be_bytes());
        sth_msg.extend_from_slice(&root);
        sth_msg.extend_from_slice(&ts_ms.to_be_bytes());
        let sig = kt_signing.sign(&sth_msg);

        let mut proof_obj = json!({
            "position": 0,
            "leaf": BASE64.encode(&leaf),
            "path": [],
        });
        if let Some(ep) = epoch_field {
            proof_obj["epoch"] = json!(ep);
        }
        json!({
            "head": {
                "size": tree_size,
                "timestamp": ts_ms,
                "root": BASE64.encode(&root),
                "signature": BASE64.encode(&sig.to_bytes()),
            },
            "proof": proof_obj,
        })
    };

    let freshness = KtFreshnessWindow {
        now_ms,
        max_past_age_ms: DEFAULT_KT_MAX_STH_AGE_MS,
        max_future_skew_ms: DEFAULT_KT_MAX_FUTURE_SKEW_MS,
    };

    // +subaddress canonicalization: logged under alice@elektrine.com, verifies for alice+news@elektrine.com
    let fresh_proof = make_proof(1, now_ms - 10_000, Some(3), 2);
    let seal_ep3 = EdgeSealConfig::HybridPqV4 {
        epoch: KeyEpoch::new(3).unwrap(),
        x25519_pub,
        mlkem768_ek: mlkem768_ek.clone(),
        kt_proof: Some(fresh_proof.clone()),
    };
    verify_edge_seal_kt_proof_with_policy(
        "Alice+Newsletter@Elektrine.com",
        &seal_ep3,
        &kt_verifying,
        None,
        freshness,
        Some(&cfg.kt_monotonic_state),
    )
    .expect("+subaddress must canonicalize to base routing address and verify");

    // Epoch mismatch between edge_seal (epoch 2) and proof (epoch 3) must fail
    let seal_ep2_mismatch = EdgeSealConfig::HybridPqV4 {
        epoch: KeyEpoch::new(2).unwrap(),
        x25519_pub,
        mlkem768_ek: mlkem768_ek.clone(),
        kt_proof: Some(fresh_proof),
    };
    assert!(
        verify_edge_seal_kt_proof_with_policy(
            base_email,
            &seal_ep2_mismatch,
            &kt_verifying,
            None,
            freshness,
            Some(&cfg.kt_monotonic_state),
        )
        .is_err()
    );

    // Monotonic epoch downgrade (epoch 3 -> epoch 2 even with matching proof) must fail
    let proof_ep2_newer_ts = make_proof(1, now_ms - 5_000, Some(2), 2);
    let seal_ep2_downgrade = EdgeSealConfig::HybridPqV4 {
        epoch: KeyEpoch::new(2).unwrap(),
        x25519_pub,
        mlkem768_ek: mlkem768_ek.clone(),
        kt_proof: Some(proof_ep2_newer_ts),
    };
    assert!(
        verify_edge_seal_kt_proof_with_policy(
            base_email,
            &seal_ep2_downgrade,
            &kt_verifying,
            None,
            freshness,
            Some(&cfg.kt_monotonic_state),
        )
        .is_err()
    );

    // Monotonic timestamp rollback must fail
    let older_ts_proof = make_proof(1, now_ms - 60_000, Some(3), 2);
    let seal_older_ts = EdgeSealConfig::HybridPqV4 {
        epoch: KeyEpoch::new(3).unwrap(),
        x25519_pub,
        mlkem768_ek: mlkem768_ek.clone(),
        kt_proof: Some(older_ts_proof),
    };
    assert!(
        verify_edge_seal_kt_proof_with_policy(
            base_email,
            &seal_older_ts,
            &kt_verifying,
            None,
            freshness,
            Some(&cfg.kt_monotonic_state),
        )
        .is_err()
    );

    // Stale STH (>24h past) and future STH (>5m future) must fail
    let stale_proof = make_proof(1, now_ms - DEFAULT_KT_MAX_STH_AGE_MS - 1_000, Some(3), 2);
    let seal_stale = EdgeSealConfig::HybridPqV4 {
        epoch: KeyEpoch::new(3).unwrap(),
        x25519_pub,
        mlkem768_ek: mlkem768_ek.clone(),
        kt_proof: Some(stale_proof),
    };
    assert!(
        verify_edge_seal_kt_proof_with_policy(
            base_email,
            &seal_stale,
            &kt_verifying,
            None,
            freshness,
            None,
        )
        .is_err()
    );

    let future_proof = make_proof(
        1,
        now_ms + DEFAULT_KT_MAX_FUTURE_SKEW_MS + 1_000,
        Some(3),
        2,
    );
    let seal_future = EdgeSealConfig::HybridPqV4 {
        epoch: KeyEpoch::new(3).unwrap(),
        x25519_pub,
        mlkem768_ek,
        kt_proof: Some(future_proof),
    };
    assert!(
        verify_edge_seal_kt_proof_with_policy(
            base_email,
            &seal_future,
            &kt_verifying,
            None,
            freshness,
            None,
        )
        .is_err()
    );
}

#[tokio::test]
async fn inbound_webhook_emits_verified_franking_stamp() {
    use elektrine_core::{
        FrankingStamp, MasterVaultKey, unseal_mailbox_hybrid_v4, verify_franking_stamp,
    };
    use tokio::sync::Mutex;

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pq_pk, pq_sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let pq_x_b64 = BASE64.encode(&pq_pk.x25519_pk);
    let pq_ek_b64 = BASE64.encode(&pq_pk.mlkem768_ek);

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<JsonValue>::new()));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = phoenix_listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&captured_clone);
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
                    let email = body_json
                        .get("email")
                        .and_then(|e| e.as_str())
                        .unwrap_or("");
                    let resp = if email == "sealed@elektrine.com" {
                        json!({
                            "exists": true,
                            "edge_seal": {
                                "version": 4,
                                "suite": "hybrid_x25519_mlkem768_xchacha20",
                                "epoch": 1,
                                "x25519_pub": x_b64,
                                "mlkem768_ek": ek_b64,
                            }
                        })
                        .to_string()
                    } else {
                        r#"{"exists":true}"#.to_string()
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

    let known_franking_key = [0x42u8; 32];
    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "franking-api-key".into(),
            None,
            None,
            false,
            primary,
        )
        .unwrap()
        .with_franking_key(known_franking_key),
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
    assert!(line.starts_with("220 "));

    cw.write_all(b"EHLO sender.example.org\r\n").await.unwrap();
    loop {
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        if line.starts_with("250 ") {
            break;
        }
    }

    cw.write_all(b"MAIL FROM:<  Alice.Sender@Example.ORG >\r\n")
        .await
        .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    for rcpt in ["plain@elektrine.com", "sealed@elektrine.com"] {
        cw.write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        creader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));
    }

    cw.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    let body_text = b"Cryptographic franking verification payload.\r\n";
    cw.write_all(
        b"From: Alice <Alice.Sender@Example.ORG>\r\n\
          To: plain@elektrine.com, sealed@elektrine.com\r\n\
          Subject: Franking Test\r\n\r\n",
    )
    .await
    .unwrap();
    cw.write_all(body_text).await.unwrap();
    cw.write_all(b".\r\n").await.unwrap();

    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "), "expected 250 Queued, got: {line}");

    let _ = cw.write_all(b"QUIT\r\n").await;

    let posts = captured.lock().await.clone();
    assert_eq!(posts.len(), 2);

    let expected_origin_hash =
        compute_sender_origin_hash(&known_franking_key, "Alice.Sender@Example.ORG");
    let unkeyed_blake3_hex = HEXLOWER.encode(blake3::hash(b"alice.sender@example.org").as_bytes());
    let expected_origin_hex = HEXLOWER.encode(&expected_origin_hash);
    assert_ne!(
        expected_origin_hex, unkeyed_blake3_hex,
        "sender_origin_hash must be keyed HMAC-SHA256, never unkeyed BLAKE3"
    );

    for post in &posts {
        let fs_value = if post.get("mta_edge_sealed") == Some(&JsonValue::Bool(true)) {
            assert!(
                post.get("franking_stamp").is_none(),
                "edge-sealed /api/mta/inbound POST must omit top-level plaintext franking_stamp"
            );
            assert_eq!(
                post["sender_origin_hash"].as_str(),
                Some(expected_origin_hex.as_str()),
                "top-level edge-sealed sender_origin_hash must use keyed HMAC-SHA256"
            );
            let msg_blob = BASE64
                .decode(
                    post["client_encrypted_payload"]["blob"]
                        .as_str()
                        .unwrap()
                        .as_bytes(),
                )
                .unwrap();
            let msg_plain = unseal_mailbox_hybrid_v4(&pq_sk, &msg_blob, "message").unwrap();
            let msg_inner: JsonValue = serde_json::from_slice(&msg_plain).unwrap();
            msg_inner
                .get("franking_stamp")
                .expect("franking_stamp must be sealed inside client_encrypted_payload")
                .clone()
        } else {
            post.get("franking_stamp")
                .expect("franking_stamp must be present in plaintext /api/mta/inbound POST")
                .clone()
        };
        let fs = &fs_value;
        let payload_hex = fs["payload_blake3"].as_str().unwrap();
        let origin_hex = fs["sender_origin_hash"].as_str().unwrap();
        let hmac_hex = fs["server_hmac_sha256"].as_str().unwrap();
        let epoch_day = fs["epoch_day"].as_u64().expect("epoch_day u64");

        assert_eq!(payload_hex.len(), 64);
        assert_eq!(origin_hex, expected_origin_hex);
        assert_eq!(hmac_hex.len(), 64);
        assert!(epoch_day > 19_000);

        let stamp = FrankingStamp {
            payload_blake3: HEXLOWER
                .decode(payload_hex.as_bytes())
                .unwrap()
                .try_into()
                .unwrap(),
            server_hmac_sha256: HEXLOWER
                .decode(hmac_hex.as_bytes())
                .unwrap()
                .try_into()
                .unwrap(),
        };
        assert!(verify_franking_stamp(
            &known_franking_key,
            &expected_origin_hash,
            body_text,
            &stamp
        ));
        assert!(!verify_franking_stamp(
            &known_franking_key,
            &expected_origin_hash,
            b"tampered body",
            &stamp
        ));
    }

    captured.lock().await.clear();
    let mut primary2 = HashSet::new();
    primary2.insert("elektrine.com".into());
    let cfg_unconfigured = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "franking-api-key".into(),
            None,
            None,
            false,
            primary2,
        )
        .unwrap()
        .without_franking_key(),
    );
    let smtp_listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr_2 = smtp_listener_2.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, peer) = smtp_listener_2.accept().await.unwrap();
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
            &cfg_unconfigured,
            &mut st,
        )
        .await;
    });

    let mut client2 = TcpStream::connect(smtp_addr_2).await.unwrap();
    let (cr2, mut cw2) = client2.split();
    let mut creader2 = BufReader::new(cr2);
    line.clear();
    creader2.read_line(&mut line).await.unwrap();
    for cmd in [
        "EHLO sender.example.org\r\n",
        "MAIL FROM:<bob@example.org>\r\n",
        "RCPT TO:<plain@elektrine.com>\r\n",
        "RCPT TO:<sealed@elektrine.com>\r\n",
    ] {
        cw2.write_all(cmd.as_bytes()).await.unwrap();
        loop {
            line.clear();
            creader2.read_line(&mut line).await.unwrap();
            if line.starts_with("250 ") {
                break;
            }
        }
    }
    cw2.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    creader2.read_line(&mut line).await.unwrap();
    cw2.write_all(
        b"From: Bob <bob@example.org>\r\nTo: plain@elektrine.com\r\nSubject: Omit Stamp\r\n\r\nHello\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader2.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));
    let _ = cw2.write_all(b"QUIT\r\n").await;

    let unconf_posts = captured.lock().await.clone();
    assert_eq!(unconf_posts.len(), 2);
    for post in &unconf_posts {
        assert!(
            post.get("franking_stamp").is_none(),
            "unconfigured ELEKTRINE_FRANKING_KEY must omit top-level franking_stamp"
        );
        if post.get("mta_edge_sealed") == Some(&JsonValue::Bool(true)) {
            let msg_blob = BASE64
                .decode(
                    post["client_encrypted_payload"]["blob"]
                        .as_str()
                        .unwrap()
                        .as_bytes(),
                )
                .unwrap();
            let msg_plain = unseal_mailbox_hybrid_v4(&pq_sk, &msg_blob, "message").unwrap();
            let msg_inner: JsonValue = serde_json::from_slice(&msg_plain).unwrap();
            assert!(
                msg_inner.get("franking_stamp").is_none(),
                "unconfigured ELEKTRINE_FRANKING_KEY must omit inner sealed franking_stamp"
            );
        }
    }
}

#[test]
fn verify_edge_seal_kt_proof_valid_and_tampered() {
    use ed25519_dalek::{Signer, SigningKey};

    let kt_signing = SigningKey::from_bytes(&[0x42u8; 32]);
    let kt_verifying = kt_signing.verifying_key();

    let x25519_pub = [0x11u8; X25519_KEY_LEN];
    let mlkem768_ek = Box::new([0x22u8; MLKEM768_EK_LEN]);

    let mut combined = Vec::with_capacity(X25519_KEY_LEN + MLKEM768_EK_LEN);
    combined.extend_from_slice(&x25519_pub);
    combined.extend_from_slice(mlkem768_ek.as_slice());
    let fp_bytes = elektrine_core::sha256_bytes(&combined);

    let email = "alice@elektrine.com";
    let addr_hash = elektrine_core::sha256_bytes(format!("elektrine-kt:{email}").as_bytes());
    let ts: u64 = current_unix_ms();

    let mut leaf = Vec::with_capacity(1 + 32 + 1 + 1 + 32 + 8);
    leaf.push(0x01);
    leaf.extend_from_slice(&addr_hash);
    leaf.push(3u8);
    leaf.push(fp_bytes.len() as u8);
    leaf.extend_from_slice(&fp_bytes);
    leaf.extend_from_slice(&ts.to_be_bytes());

    let mut leaf_hash_in = Vec::with_capacity(1 + leaf.len());
    leaf_hash_in.push(0x00);
    leaf_hash_in.extend_from_slice(&leaf);
    let root = elektrine_core::sha256_bytes(&leaf_hash_in);

    let mut sth_msg = Vec::new();
    sth_msg.extend_from_slice(b"elektrine-kt-head-v1");
    sth_msg.extend_from_slice(&1u64.to_be_bytes());
    sth_msg.extend_from_slice(&root);
    sth_msg.extend_from_slice(&ts.to_be_bytes());
    let sig = kt_signing.sign(&sth_msg);

    let valid_kt_proof = serde_json::json!({
        "head": {
            "size": 1,
            "timestamp": ts,
            "root": BASE64.encode(&root),
            "signature": BASE64.encode(&sig.to_bytes()),
        },
        "proof": {
            "position": 0,
            "leaf": BASE64.encode(&leaf),
            "path": [],
        }
    });

    let valid_seal = EdgeSealConfig::HybridPqV4 {
        x25519_pub,
        mlkem768_ek: mlkem768_ek.clone(),
        epoch: KeyEpoch::new(1).unwrap(),
        kt_proof: Some(valid_kt_proof.clone()),
    };
    assert!(verify_edge_seal_kt_proof(email, &valid_seal, &kt_verifying).is_ok());

    let omitted_seal = EdgeSealConfig::HybridPqV4 {
        x25519_pub,
        mlkem768_ek: mlkem768_ek.clone(),
        epoch: KeyEpoch::new(1).unwrap(),
        kt_proof: None,
    };
    assert!(verify_edge_seal_kt_proof(email, &omitted_seal, &kt_verifying).is_err());

    let burner_mk = [0x55u8; 64];
    let account_uuid = [0x12u8; 16];
    let burner_addr = elektrine_core::encode_stateless_burner_alias(
        &burner_mk,
        &account_uuid,
        0,
        "elektrine.com",
    )
    .unwrap();
    assert!(
        verify_edge_seal_kt_proof_with_burner(
            &burner_addr,
            &omitted_seal,
            &kt_verifying,
            Some(&burner_mk)
        )
        .is_err()
    );

    let mut burner_commit_in = Vec::with_capacity(23 + 16);
    burner_commit_in.extend_from_slice(b"elektrine-burner-kt-v1:");
    burner_commit_in.extend_from_slice(&account_uuid);
    let burner_kt_addr = format!(
        "_burner-acct-{}@elektrine.internal",
        HEXLOWER.encode(&elektrine_core::sha256_bytes(&burner_commit_in))
    );
    let burner_addr_hash =
        elektrine_core::sha256_bytes(format!("elektrine-kt:{burner_kt_addr}").as_bytes());
    let mut burner_leaf = Vec::with_capacity(75);
    burner_leaf.push(1u8);
    burner_leaf.extend_from_slice(&burner_addr_hash);
    burner_leaf.push(3u8);
    burner_leaf.push(32u8);
    burner_leaf.extend_from_slice(&fp_bytes);
    burner_leaf.extend_from_slice(&ts.to_be_bytes());
    let mut burner_leaf_hash_in = Vec::with_capacity(1 + burner_leaf.len());
    burner_leaf_hash_in.push(0x00);
    burner_leaf_hash_in.extend_from_slice(&burner_leaf);
    let burner_root = elektrine_core::sha256_bytes(&burner_leaf_hash_in);
    let mut burner_sth_msg = Vec::new();
    burner_sth_msg.extend_from_slice(b"elektrine-kt-head-v1");
    burner_sth_msg.extend_from_slice(&1u64.to_be_bytes());
    burner_sth_msg.extend_from_slice(&burner_root);
    burner_sth_msg.extend_from_slice(&ts.to_be_bytes());
    let burner_sig = kt_signing.sign(&burner_sth_msg);
    let burner_kt_proof = serde_json::json!({
        "head": {
            "size": 1,
            "timestamp": ts,
            "root": BASE64.encode(&burner_root),
            "signature": BASE64.encode(&burner_sig.to_bytes()),
        },
        "proof": {
            "position": 0,
            "leaf": BASE64.encode(&burner_leaf),
            "path": [],
        }
    });
    let burner_valid_seal = EdgeSealConfig::HybridPqV4 {
        x25519_pub,
        mlkem768_ek: mlkem768_ek.clone(),
        epoch: KeyEpoch::new(1).unwrap(),
        kt_proof: Some(burner_kt_proof),
    };
    assert!(
        verify_edge_seal_kt_proof_with_burner(
            &burner_addr,
            &burner_valid_seal,
            &kt_verifying,
            Some(&burner_mk)
        )
        .is_ok()
    );
    assert!(
        verify_edge_seal_kt_proof_with_burner(
            email,
            &omitted_seal,
            &kt_verifying,
            Some(&burner_mk)
        )
        .is_err()
    );

    let tampered_key_seal = EdgeSealConfig::HybridPqV4 {
        x25519_pub: [0x99u8; X25519_KEY_LEN],
        mlkem768_ek,
        epoch: KeyEpoch::new(1).unwrap(),
        kt_proof: Some(valid_kt_proof),
    };
    assert!(verify_edge_seal_kt_proof(email, &tampered_key_seal, &kt_verifying).is_err());

    let other_verifying = SigningKey::from_bytes(&[0x99u8; 32]).verifying_key();
    assert!(verify_edge_seal_kt_proof(email, &valid_seal, &other_verifying).is_err());

    // Finding 1 regression: v1 leaf cannot forge edge_seal.epoch > 1 or advance KtMonotonicState above 1.
    let monotonic = StdMutex::new(KtMonotonicState::default());
    let freshness = KtFreshnessWindow {
        now_ms: ts,
        max_past_age_ms: DEFAULT_KT_MAX_STH_AGE_MS,
        max_future_skew_ms: DEFAULT_KT_MAX_FUTURE_SKEW_MS,
    };
    let forged_epoch_v1_seal = EdgeSealConfig::HybridPqV4 {
        x25519_pub,
        mlkem768_ek: Box::new([0x22u8; MLKEM768_EK_LEN]),
        epoch: KeyEpoch::new(255).unwrap(),
        kt_proof: Some(serde_json::json!({
            "head": {
                "size": 1,
                "timestamp": ts,
                "root": BASE64.encode(&root),
                "signature": BASE64.encode(&sig.to_bytes()),
            },
            "proof": {
                "position": 0,
                "leaf": BASE64.encode(&leaf),
                "path": [],
            }
        })),
    };
    assert!(
        verify_edge_seal_kt_proof_with_policy(
            email,
            &forged_epoch_v1_seal,
            &kt_verifying,
            None,
            freshness,
            Some(&monotonic),
        )
        .is_err(),
        "v1 KT leaf with edge_seal.epoch=255 must be rejected"
    );
    // Monotonic state must NOT have been poisoned by the rejected v1 forgery; legitimate epoch=1 still succeeds.
    assert!(
        verify_edge_seal_kt_proof_with_policy(
            email,
            &valid_seal,
            &kt_verifying,
            None,
            freshness,
            Some(&monotonic),
        )
        .is_ok(),
        "valid v1 KT leaf at epoch=1 must still verify after rejected forgery"
    );
    // Direct KtMonotonicState check: v1 leaf (authenticated_leaf_epoch = None) cannot advance prev_ep > 1.
    let mut direct_state = KtMonotonicState::default();
    assert!(
        direct_state
            .check_and_record(email, 1, ts, root, &forged_epoch_v1_seal, None)
            .is_err(),
        "KtMonotonicState must reject unauthenticated edge_seal.epoch=255 for v1 leaf"
    );
}

#[test]
fn hybrid_v4_omits_ciphertext_and_strips_ip_headers_once() {
    use elektrine_core::{MasterVaultKey, unseal_mailbox_hybrid_v4};

    let raw = b"From: alice@example.org\r\nX-Originating-IP: 1.2.3.4\r\nX-Forwarded-For: 5.6.7.8\r\nSubject: Clean\r\n\r\nHello world\r\n";
    let scrubbed = strip_ip_headers_from_raw_bytes(raw);
    let scrubbed_str = String::from_utf8(scrubbed.to_vec()).unwrap();
    assert!(!scrubbed_str.contains("X-Originating-IP"));
    assert!(!scrubbed_str.contains("X-Forwarded-For"));
    assert!(scrubbed_str.contains("Subject: Clean"));
    assert!(scrubbed_str.contains("Hello world"));

    let parsed = parse_rfc5322_for_phoenix(raw);
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pq_pk, pq_sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let edge_seal = EdgeSealConfig::HybridPqV4 {
        epoch,
        x25519_pub: pq_pk.x25519_pk,
        mlkem768_ek: Box::new(pq_pk.mlkem768_ek),
        kt_proof: None,
    };
    let raw_b64 = BASE64.encode(scrubbed.as_slice());
    let sealed = seal_parsed_mime_for_recipient_inner(
        &edge_seal,
        &parsed,
        "alice@example.org",
        "bob@elektrine.com",
        &raw_b64,
        None,
        true,
    )
    .unwrap();
    assert!(sealed.client_encrypted_payload.get("ciphertext").is_none());
    assert!(sealed.client_encrypted_preview.get("ciphertext").is_none());
    let msg_blob = BASE64
        .decode(
            sealed.client_encrypted_payload["blob"]
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    let plain = unseal_mailbox_hybrid_v4(&pq_sk, &msg_blob, "message").unwrap();
    let inner: JsonValue = serde_json::from_slice(&plain).unwrap();
    let raw_back = BASE64
        .decode(inner["raw_source_base64"].as_str().unwrap().as_bytes())
        .unwrap();
    assert_eq!(raw_back.as_slice(), scrubbed.as_slice());
    assert!(inner["received_at"].as_str().unwrap().ends_with('Z'));

    let prev_blob = BASE64
        .decode(
            sealed.client_encrypted_preview["blob"]
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    let prev_plain = unseal_mailbox_hybrid_v4(&pq_sk, &prev_blob, "preview").unwrap();
    let prev_inner: JsonValue = serde_json::from_slice(&prev_plain).unwrap();
    assert!(prev_inner["received_at"].as_str().unwrap().ends_with('Z'));
}

#[tokio::test]
async fn edge_sealed_webhook_includes_verified_seal_receipt_when_attestation_identity_configured() {
    use crate::attestation::{
        AttestationIdentity, SEAL_RECEIPT_VERSION, build_seal_receipt_canonical_payload,
        canonical_sealed_payload_digest_hex,
    };
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use elektrine_core::MasterVaultKey;
    use std::collections::BTreeMap;
    use tokio::sync::Mutex;

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pq_pk, _pq_sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let pq_x_b64 = BASE64.encode(&pq_pk.x25519_pk);
    let pq_ek_b64 = BASE64.encode(&pq_pk.mlkem768_ek);

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<JsonValue>::new()));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = phoenix_listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&captured_clone);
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
                    })
                    .to_string();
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
                    let resp = r#"{"status":"success","message_id":100}"#;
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

    let identity = Arc::new(
        AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            false,
        )
        .expect("capture attestation identity"),
    );
    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "seal-receipt-api-key".into(),
            None,
            None,
            false,
            primary,
        )
        .unwrap()
        .with_attestation_identity(Arc::clone(&identity)),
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
        "EHLO sender.example.org\r\n",
        "MAIL FROM:<alice@example.org>\r\n",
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
    cw.write_all(
        b"From: Alice <alice@example.org>\r\nTo: sealed@elektrine.com\r\nSubject: Receipt\r\n\r\nVerified hop\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "), "expected 250 OK, got {line}");
    let _ = cw.write_all(b"QUIT\r\n").await;

    let posts = captured.lock().await.clone();
    assert_eq!(posts.len(), 1);
    let post = &posts[0];
    assert_eq!(post["mta_edge_sealed"], json!(true));
    let receipt = post
        .get("seal_receipt")
        .expect("seal_receipt must be included");
    assert_eq!(receipt["version"], SEAL_RECEIPT_VERSION);
    assert_eq!(receipt["hostname"], "mx.elektrine.com");
    assert_eq!(receipt["role"], "primary");
    assert_eq!(receipt["public_key"], identity.public_key_b64());

    let expected_digest =
        canonical_sealed_payload_digest_hex(&post["client_encrypted_payload"]).unwrap();
    assert_eq!(receipt["payload_sha256"], expected_digest);

    let pub_bytes = BASE64
        .decode(receipt["public_key"].as_str().unwrap().as_bytes())
        .unwrap();
    let sig_bytes = BASE64
        .decode(receipt["signature"].as_str().unwrap().as_bytes())
        .unwrap();
    let vk = VerifyingKey::from_bytes(&pub_bytes.try_into().unwrap()).unwrap();
    let sig = Signature::from_bytes(&sig_bytes.try_into().unwrap());
    assert_eq!(receipt["spf"], "none");
    assert_eq!(receipt["dkim"], "none");
    assert_eq!(receipt["dmarc"], "none");
    assert_eq!(receipt["kt_epoch"], "1");

    let mut fields = BTreeMap::new();
    for key in [
        "boot_id",
        "hostname",
        "payload_sha256",
        "public_key",
        "role",
        "sealed_at",
    ] {
        fields.insert(key.to_string(), receipt[key].as_str().unwrap().to_string());
    }
    for key in [
        "dkim",
        "dmarc",
        "kt_epoch",
        "kt_tree_size",
        "sender_hash",
        "spam_score",
        "spf",
    ] {
        if let Some(val) = receipt.get(key).and_then(|v| v.as_str()) {
            fields.insert(key.to_string(), val.to_string());
        }
    }
    let canonical = build_seal_receipt_canonical_payload(&fields);
    assert!(vk.verify(canonical.as_bytes(), &sig).is_ok());
}

#[tokio::test]
async fn standard_inbound_webhook_includes_verified_receive_receipt_when_attestation_identity_configured()
 {
    use crate::attestation::{
        AttestationIdentity, RECEIVE_RECEIPT_VERSION, build_receive_receipt_canonical_payload,
        canonical_raw_payload_digest_hex,
    };
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use std::collections::BTreeMap;
    use tokio::sync::Mutex;

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<JsonValue>::new()));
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
                    let resp = json!({ "exists": true }).to_string();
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
                    let resp = r#"{"status":"success","message_id":101}"#;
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

    let identity = Arc::new(
        AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            false,
        )
        .expect("capture attestation identity"),
    );
    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "receive-receipt-api-key".into(),
            None,
            None,
            false,
            primary,
        )
        .unwrap()
        .with_attestation_identity(Arc::clone(&identity)),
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
        "EHLO sender.example.org\r\n",
        "MAIL FROM:<alice@example.org>\r\n",
        "RCPT TO:<plain@elektrine.com>\r\n",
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
    cw.write_all(
        b"From: Alice <alice@example.org>\r\nTo: plain@elektrine.com\r\nMessage-ID: <plain-42@example.org>\r\nSubject: Plain Hop\r\n\r\nVerified unsealed hop\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "), "expected 250 OK, got {line}");
    let _ = cw.write_all(b"QUIT\r\n").await;

    let posts = captured.lock().await.clone();
    assert_eq!(posts.len(), 1);
    let post = &posts[0];
    assert!(post.get("mta_edge_sealed").is_none());
    let receipt = post
        .get("receive_receipt")
        .expect("receive_receipt must be included");
    assert_eq!(receipt["version"], RECEIVE_RECEIPT_VERSION);
    assert_eq!(receipt["hostname"], "mx.elektrine.com");
    assert_eq!(receipt["role"], "primary");
    assert_eq!(receipt["public_key"], identity.public_key_b64());
    assert_eq!(receipt["message_id"], "<plain-42@example.org>");

    let raw_bytes = BASE64
        .decode(post["raw_base64"].as_str().unwrap().as_bytes())
        .unwrap();
    assert_eq!(
        receipt["raw_sha256"],
        canonical_raw_payload_digest_hex(&raw_bytes)
    );

    let pub_bytes = BASE64
        .decode(receipt["public_key"].as_str().unwrap().as_bytes())
        .unwrap();
    let sig_bytes = BASE64
        .decode(receipt["signature"].as_str().unwrap().as_bytes())
        .unwrap();
    let vk = VerifyingKey::from_bytes(&pub_bytes.try_into().unwrap()).unwrap();
    let sig = Signature::from_bytes(&sig_bytes.try_into().unwrap());
    let mut fields = BTreeMap::new();
    for key in [
        "boot_id",
        "hostname",
        "message_id",
        "public_key",
        "raw_sha256",
        "received_at",
        "role",
    ] {
        fields.insert(key.to_string(), receipt[key].as_str().unwrap().to_string());
    }
    let canonical = build_receive_receipt_canonical_payload(&fields);
    assert!(vk.verify(canonical.as_bytes(), &sig).is_ok());
}

#[tokio::test]
async fn edge_sealed_webhook_with_delivery_token_omits_plaintext_rcpt_and_buckets_sealed_at() {
    use crate::attestation::{AttestationIdentity, build_seal_receipt_canonical_payload};
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use elektrine_core::MasterVaultKey;
    use std::collections::BTreeMap;
    use tokio::sync::Mutex;

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pq_pk, _pq_sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let pq_x_b64 = BASE64.encode(&pq_pk.x25519_pk);
    let pq_ek_b64 = BASE64.encode(&pq_pk.mlkem768_ek);

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<JsonValue>::new()));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = phoenix_listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&captured_clone);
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
                        "delivery_token": "blinded-tok-xyz",
                        "timestamp_bucket_secs": 86_400,
                        "edge_seal": {
                            "version": 4,
                            "suite": "hybrid_x25519_mlkem768_xchacha20",
                            "epoch": 1,
                            "x25519_pub": x_b64,
                            "mlkem768_ek": ek_b64,
                        }
                    })
                    .to_string();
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
                    let resp = r#"{"status":"success","message_id":101}"#;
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

    let identity = Arc::new(
        AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            false,
        )
        .unwrap(),
    );
    let mut primary = HashSet::new();
    primary.insert("elektrine.com".into());
    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://{phoenix_addr}"),
            "blind-tok-api-key".into(),
            None,
            None,
            false,
            primary,
        )
        .unwrap()
        .with_attestation_identity(Arc::clone(&identity)),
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
        "EHLO sender.example.org\r\n",
        "MAIL FROM:<alice@example.org>\r\n",
        "RCPT TO:<hiddenmonarch@elektrine.com>\r\n",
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
    cw.write_all(
        b"From: Alice <alice@example.org>\r\nTo: hiddenmonarch@elektrine.com\r\nDate: Mon, 16 Nov 2026 10:14:37 +0000\r\nSubject: Secret\r\n\r\nBody\r\n.\r\n",
    )
    .await
    .unwrap();
    line.clear();
    creader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "), "expected 250 OK, got {line}");
    let _ = cw.write_all(b"QUIT\r\n").await;

    let posts = captured.lock().await.clone();
    assert_eq!(posts.len(), 1);
    let post = &posts[0];
    assert_eq!(post["mta_edge_sealed"], true);
    assert_eq!(post["delivery_token"], "blinded-tok-xyz");
    assert!(
        post.get("rcpt_to").is_none(),
        "rcpt_to must be omitted when delivery_token is present"
    );
    assert_eq!(post["to"], "Encrypted recipients");

    let receipt = post
        .get("seal_receipt")
        .expect("seal_receipt must be present");
    let sealed_at = receipt["sealed_at"].as_str().unwrap();
    assert!(
        sealed_at.ends_with("T00:00:00Z"),
        "Monarch 86400s bucket must floor sealed_at to UTC midnight: {sealed_at}"
    );
    let pub_bytes = BASE64
        .decode(receipt["public_key"].as_str().unwrap().as_bytes())
        .unwrap();
    let sig_bytes = BASE64
        .decode(receipt["signature"].as_str().unwrap().as_bytes())
        .unwrap();
    let vk = VerifyingKey::from_bytes(&pub_bytes.try_into().unwrap()).unwrap();
    let sig = Signature::from_bytes(&sig_bytes.try_into().unwrap());
    assert_eq!(receipt["spf"], "none");
    assert_eq!(receipt["dkim"], "none");
    assert_eq!(receipt["dmarc"], "none");
    assert_eq!(receipt["kt_epoch"], "1");

    let mut fields = BTreeMap::new();
    for key in [
        "boot_id",
        "hostname",
        "payload_sha256",
        "public_key",
        "role",
        "sealed_at",
    ] {
        fields.insert(key.to_string(), receipt[key].as_str().unwrap().to_string());
    }
    for key in [
        "dkim",
        "dmarc",
        "kt_epoch",
        "kt_tree_size",
        "sender_hash",
        "spam_score",
        "spf",
    ] {
        if let Some(val) = receipt.get(key).and_then(|v| v.as_str()) {
            fields.insert(key.to_string(), val.to_string());
        }
    }
    let canonical = build_seal_receipt_canonical_payload(&fields);
    assert!(vk.verify(canonical.as_bytes(), &sig).is_ok());
}

#[test]
fn verify_edge_seal_kt_witness_cosignatures_enforces_origin_timestamp_and_key_id() {
    use ed25519_dalek::{Signer, SigningKey};

    let witness_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let witness_vk = witness_sk.verifying_key();
    let witness_name = "witness.example";
    let witnesses = vec![(witness_name.to_string(), witness_vk)];

    let root_b64 = BASE64.encode(&[0xABu8; 32]);
    let now_secs: u64 = 1_750_000_000;
    let freshness = KtFreshnessWindow {
        now_ms: now_secs * 1_000,
        max_past_age_ms: 3_600_000,
        max_future_skew_ms: 300_000,
    };

    let make_kid = |name: &str, vk: &KtVerifyingKey| -> [u8; 4] {
        let pk = vk.to_bytes();
        let mut buf = Vec::with_capacity(name.len() + 2 + pk.len());
        buf.extend_from_slice(name.as_bytes());
        buf.push(b'\n');
        buf.push(0x04);
        buf.extend_from_slice(&pk);
        let d = sha256_bytes(&buf);
        [d[0], d[1], d[2], d[3]]
    };

    let make_seal = |origin: &str, ts: u64, kid: [u8; 4], include_ts: bool| -> EdgeSealConfig {
        let body = format!("{origin}\n42\n{root_b64}\n");
        let raw_sig = if include_ts {
            let msg = format!("cosignature/v1\ntime {ts}\n{body}");
            let sig = witness_sk.sign(msg.as_bytes()).to_bytes();
            let mut raw = Vec::with_capacity(4 + 8 + 64);
            raw.extend_from_slice(&kid);
            raw.extend_from_slice(&ts.to_be_bytes());
            raw.extend_from_slice(&sig);
            raw
        } else {
            let sig = witness_sk.sign(body.as_bytes()).to_bytes();
            let mut raw = Vec::with_capacity(4 + 64);
            raw.extend_from_slice(&kid);
            raw.extend_from_slice(&sig);
            raw
        };
        let note = format!(
            "{body}\n\u{2014} {witness_name} {}\n",
            BASE64.encode(&raw_sig)
        );
        EdgeSealConfig::HybridPqV4 {
            epoch: KeyEpoch::new(1).unwrap(),
            x25519_pub: [0x11u8; X25519_KEY_LEN],
            mlkem768_ek: Box::new([0x22u8; MLKEM768_EK_LEN]),
            kt_proof: Some(json!({
                "head": {
                    "size": 42,
                    "root": root_b64,
                    "checkpoint": note,
                }
            })),
        }
    };

    let valid_kid = make_kid(witness_name, &witness_vk);

    // 1. Valid pinned origin + fresh timestamp + valid key id succeeds.
    let ok_seal = make_seal(DEFAULT_KT_CHECKPOINT_ORIGIN, now_secs - 30, valid_kid, true);
    verify_edge_seal_kt_witness_cosignatures(
        &ok_seal,
        &witnesses,
        1,
        DEFAULT_KT_CHECKPOINT_ORIGIN,
        freshness,
    )
    .expect("valid witness cosignature must pass");

    // 2. Wrong C2SP checkpoint origin (cross-log replay) must fail.
    let wrong_origin_seal = make_seal(
        "staging.elektrine.com/kt/v1",
        now_secs - 30,
        valid_kid,
        true,
    );
    assert!(
        verify_edge_seal_kt_witness_cosignatures(
            &wrong_origin_seal,
            &witnesses,
            1,
            DEFAULT_KT_CHECKPOINT_ORIGIN,
            freshness,
        )
        .is_err()
    );

    // 3. Stale timestamp beyond max_past_age_ms must fail.
    let stale_seal = make_seal(
        DEFAULT_KT_CHECKPOINT_ORIGIN,
        now_secs - 7_200,
        valid_kid,
        true,
    );
    assert!(
        verify_edge_seal_kt_witness_cosignatures(
            &stale_seal,
            &witnesses,
            1,
            DEFAULT_KT_CHECKPOINT_ORIGIN,
            freshness,
        )
        .is_err()
    );

    // 4. Future timestamp beyond max_future_skew_ms must fail.
    let future_seal = make_seal(
        DEFAULT_KT_CHECKPOINT_ORIGIN,
        now_secs + 600,
        valid_kid,
        true,
    );
    assert!(
        verify_edge_seal_kt_witness_cosignatures(
            &future_seal,
            &witnesses,
            1,
            DEFAULT_KT_CHECKPOINT_ORIGIN,
            freshness,
        )
        .is_err()
    );

    // 5. Timestamp-less 68-byte legacy cosignature must fail.
    let no_ts_seal = make_seal(DEFAULT_KT_CHECKPOINT_ORIGIN, now_secs, valid_kid, false);
    assert!(
        verify_edge_seal_kt_witness_cosignatures(
            &no_ts_seal,
            &witnesses,
            1,
            DEFAULT_KT_CHECKPOINT_ORIGIN,
            freshness,
        )
        .is_err()
    );

    // 6. Mismatched 4-byte C2SP key hash prefix must fail.
    let bad_kid_seal = make_seal(
        DEFAULT_KT_CHECKPOINT_ORIGIN,
        now_secs - 10,
        [0, 0, 0, 0],
        true,
    );
    assert!(
        verify_edge_seal_kt_witness_cosignatures(
            &bad_kid_seal,
            &witnesses,
            1,
            DEFAULT_KT_CHECKPOINT_ORIGIN,
            freshness,
        )
        .is_err()
    );
}

#[tokio::test]
async fn monarch_and_kt_pinned_recipients_refuse_plaintext_with_451_while_standard_delivers() {
    use ed25519_dalek::{Signer, SigningKey};
    use elektrine_core::MasterVaultKey;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    // 1. Verify ELEKTRINE_MONARCH_EMAIL_DOMAINS parser always retains hardcoded defaults.
    let parsed_default = parse_monarch_email_domains_env(None);
    assert!(parsed_default.contains("monarch.elektrine.com"));
    assert!(parsed_default.contains("murderkube.com"));
    let parsed_extra =
        parse_monarch_email_domains_env(Some(" Custom-Monarch.Example. , vault.example.net "));
    assert!(parsed_extra.contains("monarch.elektrine.com"));
    assert!(parsed_extra.contains("murderkube.com"));
    assert!(parsed_extra.contains("custom-monarch.example"));
    assert!(parsed_extra.contains("vault.example.net"));

    let kt_signing = SigningKey::from_bytes(&[0x55u8; 32]);
    let kt_verifying = kt_signing.verifying_key();

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pq_pk, _) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let pq_x25519_b64 = BASE64.encode(&pq_pk.x25519_pk);
    let pq_mlkem_b64 = BASE64.encode(pq_pk.mlkem768_ek.as_slice());

    let mut combined = Vec::with_capacity(X25519_KEY_LEN + MLKEM768_EK_LEN);
    combined.extend_from_slice(&pq_pk.x25519_pk);
    combined.extend_from_slice(pq_pk.mlkem768_ek.as_slice());
    let fp_bytes = elektrine_core::sha256_bytes(&combined);
    let now_ms = current_unix_ms();

    let make_pq_kt_proof = |email: &str, tree_size: u64| {
        let addr_hash = elektrine_core::sha256_bytes(format!("elektrine-kt:{email}").as_bytes());
        let mut leaf = Vec::new();
        leaf.push(1u8);
        leaf.extend_from_slice(&addr_hash);
        leaf.push(3u8);
        leaf.push(fp_bytes.len() as u8);
        leaf.extend_from_slice(&fp_bytes);
        leaf.extend_from_slice(&now_ms.to_be_bytes());

        let mut leaf_in = Vec::with_capacity(1 + leaf.len());
        leaf_in.push(0x00);
        leaf_in.extend_from_slice(&leaf);
        let root = elektrine_core::sha256_bytes(&leaf_in);

        let mut sth_msg = Vec::new();
        sth_msg.extend_from_slice(b"elektrine-kt-head-v1");
        sth_msg.extend_from_slice(&tree_size.to_be_bytes());
        sth_msg.extend_from_slice(&root);
        sth_msg.extend_from_slice(&now_ms.to_be_bytes());
        let sig = kt_signing.sign(&sth_msg);

        json!({
            "head": {
                "size": tree_size,
                "root": BASE64.encode(&root),
                "timestamp": now_ms,
                "signature": BASE64.encode(&sig.to_bytes()),
            },
            "proof": {
                "position": 0,
                "leaf": BASE64.encode(&leaf),
                "path": [],
            }
        })
    };

    let pinned_kt_proof = make_pq_kt_proof("pq-pinned@elektrine.com", 1);
    let standalone_kt_proof = make_pq_kt_proof("kt-standalone@elektrine.com", 2);

    let strip_edge_seal_for_pinned = Arc::new(AtomicBool::new(false));
    let strip_flag_srv = Arc::clone(&strip_edge_seal_for_pinned);
    let inbound_deliveries = Arc::new(tokio::sync::Mutex::new(Vec::<JsonValue>::new()));
    let inbound_srv = Arc::clone(&inbound_deliveries);
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let verify_calls_srv = Arc::clone(&verify_calls);

    let phoenix_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let phoenix_addr = phoenix_listener.local_addr().unwrap();

    let pq_x_srv = pq_x25519_b64.clone();
    let pq_m_srv = pq_mlkem_b64.clone();
    let pinned_kt_srv = pinned_kt_proof.clone();
    let standalone_kt_srv = standalone_kt_proof.clone();

    let server_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = phoenix_listener.accept().await {
            let strip_flag = Arc::clone(&strip_flag_srv);
            let inbound = Arc::clone(&inbound_srv);
            let vcalls = Arc::clone(&verify_calls_srv);
            let pq_x = pq_x_srv.clone();
            let pq_m = pq_m_srv.clone();
            let pinned_kt = pinned_kt_srv.clone();
            let standalone_kt = standalone_kt_srv.clone();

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
                let body_json: JsonValue = serde_json::from_slice(&body_bytes).unwrap_or_default();

                if req_line.starts_with("POST /api/mta/verify-recipient") {
                    vcalls.fetch_add(1, Ordering::SeqCst);
                    let email = body_json["email"].as_str().unwrap_or("");
                    let email_lower = email.to_ascii_lowercase();
                    let resp_val = match email_lower.as_str() {
                        // Compromised origin omits edge_seal for Monarch domains!
                        "alice@monarch.elektrine.com"
                        | "bob@murderkube.com"
                        | "eve@custom-monarch.example"
                        | "sub@mail.custom-monarch.example" => json!({
                            "exists": true,
                            "email": email
                        }),
                        // Compromised origin omits edge_seal while preflight flags are set!
                        "flagged-monarch@elektrine.com" => json!({
                            "exists": true,
                            "email": email,
                            "monarch": true
                        }),
                        "flagged-private@elektrine.com" => json!({
                            "exists": true,
                            "email": email,
                            "private_storage": true
                        }),
                        "flagged-req@elektrine.com" => json!({
                            "exists": true,
                            "email": email,
                            "edge_seal_required": true
                        }),
                        // Compromised origin omits edge_seal but standalone KT proof shows logged PQ key!
                        "kt-standalone@elektrine.com" => json!({
                            "exists": true,
                            "email": email,
                            "kt_proof": standalone_kt
                        }),
                        // Honest first delivery establishes KT pin; subsequent deliveries simulate compromised origin omitting edge_seal!
                        "pq-pinned@elektrine.com" | "pq-pinned+news@elektrine.com" => {
                            if strip_flag.load(Ordering::SeqCst) {
                                json!({
                                    "exists": true,
                                    "email": email
                                })
                            } else {
                                json!({
                                    "exists": true,
                                    "email": email,
                                    "edge_seal": {
                                        "suite": "hybrid_x25519_mlkem768_xchacha20",
                                        "version": 4,
                                        "epoch": 1,
                                        "x25519_pub": pq_x,
                                        "mlkem768_ek": pq_m,
                                        "kt_proof": pinned_kt
                                    }
                                })
                            }
                        }
                        // Ordinary Standard-account recipient (no Monarch domain, no flags, no KT pin).
                        "standard@elektrine.com" => json!({
                            "exists": true,
                            "email": email
                        }),
                        _ => json!({"exists": false}),
                    };
                    let resp_s = resp_val.to_string();
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_s}",
                                resp_s.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                } else if req_line.starts_with("POST /api/mta/inbound") {
                    inbound.lock().await.push(body_json);
                    let resp_s = r#"{"status":"success","message_id":1}"#;
                    let _ = wh
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_s}",
                                resp_s.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                }
            });
        }
    });

    let cfg = Arc::new(
        PhoenixBridgeConfig::new(
            "mx.elektrine.com".into(),
            format!("http://127.0.0.1:{}", phoenix_addr.port()),
            "test-api-key".into(),
            None,
            None,
            false,
            HashSet::from(["elektrine.com".to_string()]),
        )
        .unwrap()
        .with_kt_verify_pubkey(kt_verifying)
        .with_monarch_email_domains(["custom-monarch.example"]),
    );

    let run_smtp_rcpt = |cfg: Arc<PhoenixBridgeConfig>, rcpt: String| async move {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let srv_handle = tokio::spawn(async move {
            let (r, mut w) = tokio::io::split(server);
            let mut br = BufReader::new(r);
            let mut st = SmtpTxState::new();
            let _ = run_smtp_command_loop(
                &mut br,
                &mut w,
                "198.51.100.10".parse().unwrap(),
                true,
                ListenerMode::InboundMx25,
                &cfg,
                &mut st,
            )
            .await;
        });

        let (cr, mut cw) = tokio::io::split(client);
        let mut cbr = BufReader::new(cr);
        let mut line = String::new();

        cw.write_all(b"EHLO sender.example\r\n").await.unwrap();
        loop {
            line.clear();
            cbr.read_line(&mut line).await.unwrap();
            if line.starts_with("250 ") {
                break;
            }
        }
        cw.write_all(b"MAIL FROM:<sender@outside.example>\r\n")
            .await
            .unwrap();
        line.clear();
        cbr.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        cw.write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
            .await
            .unwrap();
        let mut rcpt_reply = String::new();
        cbr.read_line(&mut rcpt_reply).await.unwrap();

        let data_reply = if rcpt_reply.starts_with("250 ") {
            cw.write_all(b"DATA\r\n").await.unwrap();
            line.clear();
            cbr.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("354 "));
            cw.write_all(
                format!(
                    "From: sender@outside.example\r\nTo: {rcpt}\r\nSubject: Test\r\n\r\nSensitive body\r\n.\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut dr = String::new();
            cbr.read_line(&mut dr).await.unwrap();
            Some(dr)
        } else {
            None
        };

        cw.write_all(b"QUIT\r\n").await.unwrap();
        let _ = srv_handle.await;
        (rcpt_reply, data_reply)
    };

    // A. Compromised origin omitting edge_seal for Monarch domains and flagged recipients -> ALL 451!
    for refused_rcpt in [
        "alice@monarch.elektrine.com",
        "bob@murderkube.com",
        "eve@custom-monarch.example",
        "sub@mail.custom-monarch.example",
        "flagged-monarch@elektrine.com",
        "flagged-private@elektrine.com",
        "flagged-req@elektrine.com",
        "kt-standalone@elektrine.com",
    ] {
        let (rcpt_reply, data_reply) =
            run_smtp_rcpt(Arc::clone(&cfg), refused_rcpt.to_string()).await;
        assert!(
            rcpt_reply.starts_with("451 "),
            "expected 451 refusal for {refused_rcpt}, got {rcpt_reply:?}"
        );
        assert!(data_reply.is_none());
    }
    assert!(
        inbound_deliveries.lock().await.is_empty(),
        "no plaintext webhook must ever be posted for refused recipients"
    );

    // B. First delivery to pq-pinned@elektrine.com with valid KT-verified Hybrid PQ edge_seal succeeds (250) and pins recipient.
    let (rcpt_ok, data_ok) =
        run_smtp_rcpt(Arc::clone(&cfg), "pq-pinned@elektrine.com".to_string()).await;
    assert!(rcpt_ok.starts_with("250 "), "got {rcpt_ok:?}");
    assert!(
        data_ok.as_deref().is_some_and(|s| s.starts_with("250 ")),
        "got {data_ok:?}"
    );
    {
        let delivered = inbound_deliveries.lock().await;
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0]["mta_edge_sealed"], json!(true));
    }

    // C. Now simulate compromised core-us-01 omitting edge_seal for the KT-pinned PQ recipient (both exact address AND +tag variant!) -> 451!
    assert!(cfg.is_recipient_pq_pinned("pq-pinned@elektrine.com"));
    assert!(cfg.is_recipient_pq_pinned("pq-pinned+news@elektrine.com"));
    assert!(!cfg.is_recipient_pq_pinned("standard@elektrine.com"));
    strip_edge_seal_for_pinned.store(true, Ordering::SeqCst);
    for stripped_rcpt in [
        "pq-pinned@elektrine.com",
        "PQ-PINNED@elektrine.com",
        "pq-pinned+news@elektrine.com",
    ] {
        let (rcpt_reply, data_reply) =
            run_smtp_rcpt(Arc::clone(&cfg), stripped_rcpt.to_string()).await;
        assert!(
            rcpt_reply.starts_with("451 "),
            "expected 451 refusal when compromised origin omits edge_seal for KT-pinned {stripped_rcpt}, got {rcpt_reply:?}"
        );
        assert!(data_reply.is_none());
    }
    assert_eq!(
        inbound_deliveries.lock().await.len(),
        1,
        "KT-pinned PQ recipient must never be downgraded to plaintext"
    );

    // D. Defense-in-depth inside DATA (`ingest_and_forward_to_phoenix`): even if SmtpTxState
    //    had a Monarch recipient without edge_seal, DATA returns TempDefer451 and posts NOTHING.
    {
        let raw_data = b"From: sender@outside.example\r\nTo: alice@monarch.elektrine.com\r\nSubject: Bypass\r\n\r\nSecret\r\n.\r\n";
        let mut br = BufReader::new(&raw_data[..]);
        let mut st = SmtpTxState::new();
        st.mail_from = Some("sender@outside.example".to_string());
        st.recipients
            .push("alice@monarch.elektrine.com".to_string());
        st.recipient_set
            .insert("alice@monarch.elektrine.com".to_string());
        st.recipient_edge_seals
            .insert("alice@monarch.elektrine.com".to_string(), None);
        let outcome =
            ingest_and_forward_to_phoenix(&mut br, "198.51.100.10".parse().unwrap(), &cfg, &st)
                .await
                .unwrap();
        assert_eq!(outcome, WebhookDeliveryOutcome::TempDefer451);
        assert_eq!(inbound_deliveries.lock().await.len(), 1);
    }

    // E. Ordinary Standard-account recipient continues delivering normally (250) with plaintext webhook!
    let (std_rcpt, std_data) =
        run_smtp_rcpt(Arc::clone(&cfg), "standard@elektrine.com".to_string()).await;
    assert!(std_rcpt.starts_with("250 "), "got {std_rcpt:?}");
    assert!(
        std_data.as_deref().is_some_and(|s| s.starts_with("250 ")),
        "got {std_data:?}"
    );
    {
        let delivered = inbound_deliveries.lock().await;
        assert_eq!(delivered.len(), 2);
        assert_eq!(delivered[1]["rcpt_to"], json!("standard@elektrine.com"));
        assert!(delivered[1].get("raw_base64").is_some());
    }

    server_task.abort();
}

#[test]
fn standalone_vrf_pq_kt_proof_verifies_without_double_hashing_and_rejects_tampering() {
    use ed25519_dalek::{Signer, SigningKey};
    use elektrine_core::{kt_vrf_key_commitment, r255_vrf_prove};

    let kt_signing = SigningKey::from_bytes(&[0x61u8; 32]);
    let kt_verifying = kt_signing.verifying_key();

    let mut vrf_sk_le = [0u8; 32];
    vrf_sk_le[0] = 0x2a;
    vrf_sk_le[31] = 0x01;

    let recipient = "vrf-pq@elektrine.com";
    let (vrf_proof, vrf_index, vrf_pub) = r255_vrf_prove(&vrf_sk_le, recipient).unwrap();

    let mut endorse_msg = Vec::with_capacity(23 + 32);
    endorse_msg.extend_from_slice(b"elektrine-kt-vrf-key-v1");
    endorse_msg.extend_from_slice(&vrf_pub);
    let vrf_sig = kt_signing.sign(&endorse_msg);

    let now_ms = current_unix_ms();
    let freshness = KtFreshnessWindow {
        now_ms,
        max_past_age_ms: DEFAULT_KT_MAX_STH_AGE_MS,
        max_future_skew_ms: DEFAULT_KT_MAX_FUTURE_SKEW_MS,
    };

    let make_vrf_proof_json = |kind: u8,
                               override_root: Option<[u8; 32]>,
                               override_vrf_sig: Option<[u8; 64]>,
                               override_vrf_proof: Option<[u8; KT_VRF_PROOF_LEN]>,
                               override_sth_sig: Option<[u8; 64]>| {
        let raw_fp = [0xABu8; 32];
        let commitment = kt_vrf_key_commitment(&vrf_index, kind, &raw_fp);

        let mut leaf = Vec::with_capacity(75);
        leaf.push(3u8);
        leaf.extend_from_slice(&vrf_index);
        leaf.push(kind);
        leaf.push(32u8);
        leaf.extend_from_slice(&commitment);
        leaf.extend_from_slice(&now_ms.to_be_bytes());

        // 2-leaf Merkle tree at position 0 with sibling at position 1.
        let mut leaf0_in = Vec::with_capacity(1 + leaf.len());
        leaf0_in.push(0x00u8);
        leaf0_in.extend_from_slice(&leaf);
        let leaf0_hash = elektrine_core::sha256_bytes(&leaf0_in);
        let sibling_hash = elektrine_core::sha256_bytes(b"\x00sibling-leaf");

        let mut node_in = [0u8; 65];
        node_in[0] = 0x01u8;
        node_in[1..33].copy_from_slice(&leaf0_hash);
        node_in[33..65].copy_from_slice(&sibling_hash);
        let root = override_root.unwrap_or_else(|| elektrine_core::sha256_bytes(&node_in));

        let tree_size = 2u64;
        let mut sth_msg = Vec::new();
        sth_msg.extend_from_slice(b"elektrine-kt-head-v1");
        sth_msg.extend_from_slice(&tree_size.to_be_bytes());
        sth_msg.extend_from_slice(&root);
        sth_msg.extend_from_slice(&now_ms.to_be_bytes());
        let sth_sig = override_sth_sig.unwrap_or_else(|| kt_signing.sign(&sth_msg).to_bytes());

        json!({
            "head": {
                "size": tree_size,
                "root": BASE64.encode(&root),
                "timestamp": now_ms,
                "signature": BASE64.encode(&sth_sig),
                "vrf_public_key": BASE64.encode(&vrf_pub),
                "vrf_signature": BASE64.encode(&override_vrf_sig.unwrap_or_else(|| vrf_sig.to_bytes())),
            },
            "proof": {
                "position": 0,
                "leaf": BASE64.encode(&leaf),
                "path": [BASE64.encode(&sibling_hash)],
                "vrf_proof": BASE64.encode(&override_vrf_proof.unwrap_or(vrf_proof)),
            }
        })
    };

    // 1. Valid VRF PQ (leaf[0] == 3, kind == 3) proof MUST return Ok(true)!
    let valid_vrf_pq = make_vrf_proof_json(3, None, None, None, None);
    assert!(
        verify_standalone_kt_proof_shows_pq_key(
            recipient,
            &valid_vrf_pq,
            &kt_verifying,
            None,
            freshness,
        )
        .expect("valid VRF PQ proof must verify without double-hashing")
    );
    // Subaddress (+tag) canonicalizes to same recipient and also returns Ok(true).
    assert!(
        verify_standalone_kt_proof_shows_pq_key(
            "vrf-pq+tag@elektrine.com",
            &valid_vrf_pq,
            &kt_verifying,
            None,
            freshness,
        )
        .unwrap()
    );

    // 2. Non-PQ VRF leaf (kind == 1 OpenPGP) returns Ok(false).
    let non_pq_vrf = make_vrf_proof_json(1, None, None, None, None);
    assert!(
        !verify_standalone_kt_proof_shows_pq_key(
            recipient,
            &non_pq_vrf,
            &kt_verifying,
            None,
            freshness,
        )
        .unwrap()
    );

    // 3. Wrong recipient address MUST fail (Err).
    assert!(
        verify_standalone_kt_proof_shows_pq_key(
            "other@elektrine.com",
            &valid_vrf_pq,
            &kt_verifying,
            None,
            freshness,
        )
        .is_err()
    );

    // 4. Tampered VRF endorsement signature MUST fail (Err).
    let mut bad_vrf_sig = vrf_sig.to_bytes();
    bad_vrf_sig[0] ^= 0x01;
    let bad_endorse = make_vrf_proof_json(3, None, Some(bad_vrf_sig), None, None);
    assert!(
        verify_standalone_kt_proof_shows_pq_key(
            recipient,
            &bad_endorse,
            &kt_verifying,
            None,
            freshness,
        )
        .is_err()
    );

    // 5. Tampered VRF proof bytes MUST fail (Err).
    let mut bad_proof_bytes = vrf_proof;
    bad_proof_bytes[40] ^= 0x80;
    let bad_vrf_proof = make_vrf_proof_json(3, None, None, Some(bad_proof_bytes), None);
    assert!(
        verify_standalone_kt_proof_shows_pq_key(
            recipient,
            &bad_vrf_proof,
            &kt_verifying,
            None,
            freshness,
        )
        .is_err()
    );

    // 6. Tampered STH signature MUST fail (Err).
    let bad_sth = make_vrf_proof_json(3, None, None, None, Some([0xFFu8; 64]));
    assert!(
        verify_standalone_kt_proof_shows_pq_key(
            recipient,
            &bad_sth,
            &kt_verifying,
            None,
            freshness,
        )
        .is_err()
    );

    // 7. Tampered Merkle root (signed over wrong root) MUST fail (Err).
    let bad_root = make_vrf_proof_json(3, Some([0x99u8; 32]), None, None, None);
    assert!(
        verify_standalone_kt_proof_shows_pq_key(
            recipient,
            &bad_root,
            &kt_verifying,
            None,
            freshness,
        )
        .is_err()
    );
}

#[tokio::test]
async fn inbound_hybrid_v4_emits_verified_ctx_tag_and_ghost_pool_routes_without_delivery_token() {
    use elektrine_core::{
        KeyEpoch, MasterVaultKey, omr, unseal_mailbox_hybrid_v4_with_ctx,
    };
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Verify Hybrid PQ V4 inbound edge seal attaches a verified CTX CMT-4 `ctx_tag`.
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(3).unwrap();
    let (pk, sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let edge_seal = EdgeSealConfig::HybridPqV4 {
        epoch,
        x25519_pub: pk.x25519_pk,
        mlkem768_ek: Box::new(pk.mlkem768_ek),
        kt_proof: None,
    };
    let mut msg = JsonMap::new();
    msg.insert("subject".into(), json!("Hello Ghost Pool"));
    msg.insert("text_body".into(), json!("Confidential inbound payload"));
    let (env, _) = seal_json_map_for_edge(msg, "message", &edge_seal).unwrap();
    let blob = BASE64
        .decode(env["blob"].as_str().unwrap().as_bytes())
        .unwrap();
    let ctx_raw = BASE64
        .decode(env["ctx_tag"].as_str().unwrap().as_bytes())
        .unwrap();
    let ctx_arr: [u8; 32] = ctx_raw.try_into().unwrap();
    let plain = unseal_mailbox_hybrid_v4_with_ctx(&sk, &blob, "message", Some(&ctx_arr)).unwrap();
    assert!(std::str::from_utf8(&plain).unwrap().contains("Confidential inbound payload"));
    let mut bad_ctx = ctx_arr;
    bad_ctx[0] ^= 0x80;
    assert!(unseal_mailbox_hybrid_v4_with_ctx(&sk, &blob, "message", Some(&bad_ctx)).is_err());

    // 2. Verify parse_verify_recipient_response parses `omr_clue_public_key_b64` and
    //    `maybe_deliver_via_monarch_ghost_pool` delivers to `/api/mta/monarch-ghost-deliver`
    //    with ZERO `delivery_token`, ZERO `rcpt_to`, and a valid CTX-sealed CAS blob!
    let (_omr_sk, omr_pk, _omr_det) = omr::omr_keygen().unwrap();
    let omr_pk_bytes = omr_pk.to_bytes();
    let verify_resp = serde_json::to_vec(&json!({
        "exists": true,
        "monarch": true,
        "private_storage": true,
        "edge_seal_required": true,
        "delivery_token": "opaque-token-must-be-stripped",
        "omr_clue_public_key_b64": BASE64.encode(&omr_pk_bytes),
    }))
    .unwrap();
    let ver = parse_verify_recipient_response(200, &verify_resp).unwrap();
    assert_eq!(ver.omr_clue_public_key.as_deref(), Some(omr_pk_bytes.as_slice()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(None::<(String, JsonValue)>));
    let cap_srv = Arc::clone(&captured);
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (rh, mut wh) = sock.split();
        let mut reader = BufReader::new(rh);
        let mut req_line = String::new();
        reader.read_line(&mut req_line).await.unwrap();
        let mut content_len = 0usize;
        let mut hdr_line = String::new();
        loop {
            hdr_line.clear();
            let n = reader.read_line(&mut hdr_line).await.unwrap();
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
        reader.read_exact(&mut body_bytes).await.unwrap();
        let body: JsonValue = serde_json::from_slice(&body_bytes).unwrap();
        *cap_srv.lock().unwrap() = Some((req_line, body));
        let resp = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}";
        wh.write_all(resp).await.unwrap();
    });

    let cfg = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        format!("http://127.0.0.1:{}", addr.port()),
        "test-key".into(),
        None,
        None,
        false,
        HashSet::from(["elektrine.com".to_string()]),
    )
    .unwrap();

    let mut sealed_payload = JsonMap::new();
    sealed_payload.insert("mta_edge_sealed".into(), json!(true));
    sealed_payload.insert("delivery_token".into(), json!("opaque-token-must-be-stripped"));
    sealed_payload.insert("rcpt_to".into(), json!("alice@monarch.elektrine.com"));
    sealed_payload.insert("client_encrypted_payload".into(), env);

    let outcome = maybe_deliver_via_monarch_ghost_pool(&cfg, Some(&ver), &sealed_payload, false)
        .await
        .unwrap();
    assert_eq!(outcome, Some(WebhookDeliveryOutcome::Accepted250));
    srv.await.unwrap();

    let (req_line, ghost_body) = captured.lock().unwrap().clone().unwrap();
    assert!(req_line.starts_with("POST /api/mta/monarch-ghost-deliver "));
    assert!(ghost_body.get("delivery_token").is_none());
    assert!(ghost_body.get("rcpt_to").is_none());
    assert!(ghost_body.get("mailbox_id").is_none());

    let ptr_bytes = BASE64
        .decode(ghost_body["payload_b64"].as_str().unwrap().as_bytes())
        .unwrap();
    let ptr_256: [u8; omr::OMR_PAYLOAD_LEN] = ptr_bytes.try_into().unwrap();
    let cas_ct = BASE64
        .decode(ghost_body["cas_ciphertext_b64"].as_str().unwrap().as_bytes())
        .unwrap();
    let opened_inner = omr::open_ghost_inbound_cas_envelope(&ptr_256, &cas_ct).unwrap();
    let opened_json: JsonValue = serde_json::from_slice(&opened_inner).unwrap();
    assert_eq!(opened_json["mta_edge_sealed"], json!(true));
    assert!(opened_json.get("delivery_token").is_none());
    assert!(opened_json.get("rcpt_to").is_none());
}

#[tokio::test]
async fn high14_monarch_blind_route_404_fails_closed_without_plaintext_lookup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests: Arc<std::sync::Mutex<Vec<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let reqs_srv = Arc::clone(&requests);

    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let reqs = Arc::clone(&reqs_srv);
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
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body).await;
                }
                reqs.lock()
                    .unwrap()
                    .push((req_line.clone(), String::from_utf8_lossy(&body).to_string()));

                if req_line.starts_with("POST /api/mta/blind-route ") {
                    let resp = b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"error\":\"not_found\"}  ";
                    let _ = wh.write_all(resp).await;
                } else {
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"exists\":true}";
                    let _ = wh.write_all(resp).await;
                }
            });
        }
    });

    let cfg = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        format!("http://127.0.0.1:{}", addr.port()),
        "test-key".into(),
        None,
        None,
        false,
        HashSet::from(["elektrine.com".to_string()]),
    )
    .unwrap();

    // 1. blind_monarch_route_tokens must return Err on HTTP 404 (never Ok(None)).
    let tok_res = cfg
        .blind_monarch_route_tokens("secret-alice@monarch.elektrine.com")
        .await;
    assert!(
        tok_res.is_err(),
        "blind_monarch_route_tokens must fail closed on HTTP 404"
    );

    // 2. verify_recipient_with_seal must fail closed and NEVER fall back to
    // sending plaintext Monarch recipient addresses to /api/mta/verify-recipient.
    let ver_res = cfg
        .verify_recipient_with_seal("secret-alice@monarch.elektrine.com")
        .await;
    assert!(
        ver_res.is_err(),
        "verify_recipient_with_seal must fail closed when blind-route returns HTTP 404"
    );

    let recorded = requests.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    for (req_line, body) in &recorded {
        assert!(
            req_line.starts_with("POST /api/mta/blind-route "),
            "must never call /api/mta/verify-recipient on blind-route 404, saw {req_line}"
        );
        assert!(
            !body.contains("secret-alice@monarch.elektrine.com"),
            "plaintext Monarch recipient address must never be transmitted"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn crit03_experimental_v1_omr_clue_generation_gated_off_in_prod_by_default() {
    use elektrine_core::omr;

    // Production default (is_test_cfg = false): disabled unless explicitly opted in.
    assert!(!omr_experimental_v1_allowed_from_env(None, false));
    assert!(!omr_experimental_v1_allowed_from_env(Some(""), false));
    assert!(!omr_experimental_v1_allowed_from_env(Some("0"), false));
    assert!(!omr_experimental_v1_allowed_from_env(Some("false"), false));
    assert!(!omr_experimental_v1_allowed_from_env(Some("no"), false));
    assert!(omr_experimental_v1_allowed_from_env(Some("1"), false));
    assert!(omr_experimental_v1_allowed_from_env(Some("true"), false));
    assert!(omr_experimental_v1_allowed_from_env(Some("YES"), false));

    // In test cfg, default allows existing test fixtures when env var is unset,
    // while explicit false/0 still disables it.
    assert!(omr_experimental_v1_allowed_from_env(None, true));
    assert!(!omr_experimental_v1_allowed_from_env(Some("0"), true));
    assert!(!omr_experimental_v1_allowed_from_env(Some("false"), true));

    // When gated off, maybe_deliver_via_monarch_ghost_pool_with_gate returns Ok(None)
    // without generating a weak N=256 clue or touching the network.
    let (_omr_sk, omr_pk, _omr_det) = omr::omr_keygen().unwrap();
    let ver = RecipientVerification {
        exists: true,
        edge_seal: None,
        delivery_token: None,
        monarch: true,
        private_storage: true,
        edge_seal_required: true,
        top_level_kt_proof: None,
        kt_non_membership_proof: None,
        timestamp_bucket_secs: 0,
        omr_clue_public_key: Some(omr_pk.to_bytes()),
    };
    let cfg = PhoenixBridgeConfig::new(
        "mx.elektrine.com".into(),
        "http://127.0.0.1:1".into(),
        "test-key".into(),
        None,
        None,
        false,
        HashSet::from(["elektrine.com".to_string()]),
    )
    .unwrap();
    let mut sealed_payload = JsonMap::new();
    sealed_payload.insert("mta_edge_sealed".into(), json!(true));
    let outcome = maybe_deliver_via_monarch_ghost_pool_with_gate(
        &cfg,
        Some(&ver),
        &sealed_payload,
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome, None,
        "experimental v1 OMR clue generation must return Ok(None) when gated off"
    );
}
