use super::*;

fn test_pds() -> Arc<SocialPdsRuntime> {
    let dir = std::env::temp_dir().join(format!("pds-test-{}", uuid::Uuid::new_v4()));
    let store = SealedStoreConfig {
        retention: RetentionMode::RamOnly,
        state_root: dir,
    };
    Arc::new(
        SocialPdsRuntime::new(
            "social.alice.org".into(),
            "alice.org".into(),
            "alice".into(),
            "pds-admin-token".into(),
            5000,
            true,
            store,
            None,
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn dual_protocol_post_serves_rfc3339_rsa_pem_and_real_carv1_repo() {
    let pds = test_pds();
    let post = pds
        .create_post(
            "Hello fediverse & bluesky!".into(),
            None,
            None,
            "public".into(),
        )
        .unwrap();
    assert!(post.cid.starts_with("bafyrei"));
    assert!(post.created_at.contains('T') && post.created_at.ends_with('Z'));

    let actor = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/users/alice".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(actor.status, 200);
    let actor_json: serde_json::Value = serde_json::from_slice(&actor.body).unwrap();
    assert!(
        actor_json["publicKey"]["publicKeyPem"]
            .as_str()
            .unwrap()
            .contains("BEGIN PUBLIC KEY")
    );

    let did_doc = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/.well-known/did.json".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(did_doc.status, 200);
    let did_json: serde_json::Value = serde_json::from_slice(&did_doc.body).unwrap();
    assert_eq!(
        did_json["alsoKnownAs"],
        serde_json::json!(["at://alice.alice.org"])
    );
    let multikey = did_json["verificationMethod"][0]["publicKeyMultibase"]
        .as_str()
        .unwrap();
    assert!(
        multikey.starts_with("zDna"),
        "did.json #atproto key must be a P-256 multikey (zDna...), got {multikey}"
    );

    let car_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.sync.getRepo".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(car_resp.status, 200);
    assert_eq!(car_resp.content_type, "application/vnd.ipld.car");
    assert!(car_resp.body.len() > 100);
}

#[tokio::test]
async fn activitypub_inbox_verifies_rsa_sha256_rfc7231_date_digest_and_replay() {
    let pds = test_pds();
    let (remote_sk, remote_pem) = generate_rsa_2048_spki_keypair().unwrap();
    let key_id = "https://remote.example/users/bob#main-key";
    pds.state
        .write()
        .unwrap()
        .cached_actor_keys
        .insert(key_id.to_string(), CachedActorKey::RsaPem(remote_pem));

    let body = br#"{"type":"Follow","actor":"https://remote.example/users/bob","object":"https://social.alice.org/users/alice"}"#.to_vec();
    let digest = format!("SHA-256={}", BASE64.encode(&Sha256::digest(&body)));
    let date = format_http_date(unix_now());
    let host = "social.alice.org";
    let signing_str = format!(
        "(request-target): post /users/alice/inbox\nhost: {host}\ndate: {date}\ndigest: {digest}"
    );
    let signer = RsaSigningKey::<Sha256>::new(remote_sk);
    let sig = BASE64.encode(&signer.sign(signing_str.as_bytes()).to_bytes());
    let sig_hdr = format!(
        "keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig}\""
    );

    let mut headers = HashMap::new();
    headers.insert("host".into(), host.into());
    headers.insert("date".into(), date);
    headers.insert("digest".into(), digest);
    headers.insert("signature".into(), sig_hdr);

    let req = HttpRequest {
        method: "POST".into(),
        path: "/users/alice/inbox".into(),
        query: String::new(),
        headers,
        body,
    };
    assert_eq!(pds.handle(req.clone()).await.status, 202);
    assert_eq!(pds.state.read().unwrap().followers.len(), 1);
    // Replay rejected.
    assert_eq!(pds.handle(req).await.status, 401);
}

#[test]
fn outbound_activitypub_signing_produces_verifiable_rsa_sha256_signature() {
    let pds = test_pds();
    let post = pds
        .create_post("Federated outbound note".into(), None, None, "public".into())
        .unwrap();
    let activity = pds.build_create_activity(&post);
    let body = serde_json::to_vec(&activity).unwrap();
    let headers = pds
        .sign_outbound_activity_headers("https://mastodon.social/inbox", &body)
        .unwrap();
    let date_val = headers.iter().find(|(k, _)| k == "Date").unwrap().1.clone();
    assert!(parse_http_date(&date_val).is_some());
    let sig_val = headers.iter().find(|(k, _)| k == "Signature").unwrap().1.clone();
    assert!(sig_val.contains("algorithm=\"rsa-sha256\""));
}

#[tokio::test]
async fn browser_visits_redirect_to_profile_url_while_activitypub_gets_actor_json() {
    let pds = test_pds();
    let browser = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/".into(),
            query: String::new(),
            headers: HashMap::from([("accept".into(), "text/html".into())]),
            body: Vec::new(),
        })
        .await;
    assert_eq!(browser.status, 302);
    let loc = browser
        .extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.as_str());
    assert_eq!(loc, Some("https://elektrine.com/@alice"));

    let timeline = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/timeline".into(),
            query: String::new(),
            headers: HashMap::from([("accept".into(), "text/html".into())]),
            body: Vec::new(),
        })
        .await;
    assert_eq!(timeline.status, 302);
    let tl_loc = timeline
        .extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.as_str());
    assert_eq!(tl_loc, Some("https://elektrine.com/timeline?filter=nodes"));

    let fedi = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/@alice".into(),
            query: String::new(),
            headers: HashMap::from([(
                "accept".into(),
                "application/activity+json".into(),
            )]),
            body: Vec::new(),
        })
        .await;
    assert_eq!(fedi.status, 200);
    let json: serde_json::Value = serde_json::from_slice(&fedi.body).unwrap();
    assert_eq!(json["type"].as_str(), Some("Person"));
    assert_eq!(json["url"].as_str(), Some("https://elektrine.com/@alice"));
}

#[tokio::test]
async fn h10_enforces_host_match_actor_doc_fields_multibase_and_fail_closed_replay() {
    let pds = test_pds();
    assert_eq!(
        extract_host_from_https("https://Blocked.Example./users/bob#main-key").as_deref(),
        Some("blocked.example")
    );

    // Actor document validation must fail closed when id / publicKey.id / publicKey.owner missing or mismatched.
    let actor_url = "https://remote.example/users/bob";
    let key_id = "https://remote.example/users/bob#main-key";
    let sk = SigningKey::from_bytes(&[23u8; 32]);
    let mut mc = vec![0xed, 0x01];
    mc.extend_from_slice(sk.verifying_key().as_bytes());
    let mb = format!("z{}", crate::atproto::encode_base58btc(&mc));

    let missing_owner = serde_json::json!({
        "id": actor_url,
        "publicKey": { "id": key_id, "publicKeyMultibase": mb }
    });
    assert!(parse_remote_actor_document_key(&missing_owner, actor_url, key_id).is_err());

    let wrong_owner = serde_json::json!({
        "id": actor_url,
        "publicKey": {
            "id": key_id,
            "owner": "https://other.example/users/mallory",
            "publicKeyMultibase": mb
        }
    });
    assert!(parse_remote_actor_document_key(&wrong_owner, actor_url, key_id).is_err());

    let bad_prefix = serde_json::json!({
        "id": actor_url,
        "publicKey": {
            "id": key_id,
            "owner": actor_url,
            "publicKeyMultibase": "fdeadbeef"
        }
    });
    assert!(parse_remote_actor_document_key(&bad_prefix, actor_url, key_id).is_err());

    let valid_doc = serde_json::json!({
        "id": actor_url,
        "publicKey": {
            "id": key_id,
            "owner": actor_url,
            "publicKeyMultibase": mb
        }
    });
    let parsed_key = parse_remote_actor_document_key(&valid_doc, actor_url, key_id).unwrap();
    match parsed_key {
        CachedActorKey::Ed25519B64Url(b64) => {
            assert_eq!(b64, BASE64URL_NOPAD.encode(sk.verifying_key().as_bytes()));
        }
        _ => panic!("expected Ed25519B64Url"),
    }

    // Host header mismatch rejected.
    let (remote_sk, remote_pem) = generate_rsa_2048_spki_keypair().unwrap();
    pds.state
        .write()
        .unwrap()
        .cached_actor_keys
        .insert(key_id.to_string(), CachedActorKey::RsaPem(remote_pem));

    let body = br#"{"type":"Follow","actor":"https://remote.example/users/bob","object":"https://social.alice.org/users/alice"}"#.to_vec();
    let digest = format!("SHA-256={}", BASE64.encode(&Sha256::digest(&body)));
    let date = format_http_date(unix_now());
    let signer = RsaSigningKey::<Sha256>::new(remote_sk);

    let wrong_host = "other.victim.org";
    let signing_wrong = format!(
        "(request-target): post /users/alice/inbox\nhost: {wrong_host}\ndate: {date}\ndigest: {digest}"
    );
    let sig_wrong = BASE64.encode(&signer.sign(signing_wrong.as_bytes()).to_bytes());
    let wrong_req = HttpRequest {
        method: "POST".into(),
        path: "/users/alice/inbox".into(),
        query: String::new(),
        headers: HashMap::from([
            ("host".into(), wrong_host.into()),
            ("date".into(), date.clone()),
            ("digest".into(), digest.clone()),
            (
                "signature".into(),
                format!(
                    "keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig_wrong}\""
                ),
            ),
        ]),
        body: body.clone(),
    };
    assert_eq!(pds.handle(wrong_req).await.status, 401);

    // Saturated replay cache fails closed with 429.
    let now_u = unix_now();
    {
        let mut cache = pds.replay_cache.write().unwrap();
        for i in 0..MAX_REPLAY_KEYS {
            cache.insert(format!("fill-{i}"), now_u);
        }
    }
    let good_host = "social.alice.org";
    let signing_ok = format!(
        "(request-target): post /users/alice/inbox\nhost: {good_host}\ndate: {date}\ndigest: {digest}"
    );
    let sig_ok = BASE64.encode(&signer.sign(signing_ok.as_bytes()).to_bytes());
    let sat_req = HttpRequest {
        method: "POST".into(),
        path: "/users/alice/inbox".into(),
        query: String::new(),
        headers: HashMap::from([
            ("host".into(), good_host.into()),
            ("date".into(), date),
            ("digest".into(), digest),
            (
                "signature".into(),
                format!(
                    "keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig_ok}\""
                ),
            ),
        ]),
        body,
    };
    assert_eq!(pds.handle(sat_req).await.status, 429);
}

fn signed_admin_hdr(tok: &str, method: &str, path: &str, body: &[u8]) -> HashMap<String, String> {
    let ts = unix_now() as i64;
    let nonce = format!("n-{}", uuid::Uuid::new_v4());
    let sig = crate::http::compute_admin_hmac_hex(tok, method, path, ts, Some(&nonce), body)
        .unwrap();
    HashMap::from([
        ("authorization".into(), format!("Bearer {tok}")),
        ("x-elektrine-timestamp".into(), ts.to_string()),
        ("x-elektrine-nonce".into(), nonce),
        ("x-elektrine-signature".into(), sig),
    ])
}

#[tokio::test]
async fn social_pds_edit_delete_attachments_blobs_avatar_and_firehose() {
    let pds = test_pds();
    let tok = pds.admin_token.clone();
    let auth_hdr = || HashMap::from([("authorization".into(), format!("Bearer {tok}"))]);

    // Bare Bearer without HMAC signature must be rejected on /api/admin/* endpoints.
    let unsigned_resp = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/api/admin/posts".into(),
            query: String::new(),
            headers: auth_hdr(),
            body: br#"{"content":"unsigned"}"#.to_vec(),
        })
        .await;
    assert_eq!(unsigned_resp.status, 401);

    // Upload & fetch blob
    let mut blob_hdr = auth_hdr();
    blob_hdr.insert("content-type".into(), "image/png".into());
    let upload_resp = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/xrpc/com.atproto.repo.uploadBlob".into(),
            query: String::new(),
            headers: blob_hdr,
            body: b"\x89PNG\r\n\x1a\ntestblob".to_vec(),
        })
        .await;
    assert_eq!(upload_resp.status, 200);
    let blob_json: serde_json::Value = serde_json::from_slice(&upload_resp.body).unwrap();
    let cid = blob_json["blob"]["ref"]["$link"].as_str().unwrap().to_string();
    assert!(cid.starts_with("bafk"));

    let get_blob = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.sync.getBlob".into(),
            query: format!("cid={cid}"),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(get_blob.status, 200);
    assert_eq!(get_blob.body, b"\x89PNG\r\n\x1a\ntestblob");

    // Create post with attachment + in_reply_to
    let create_body = br#"{"content":"Hello media!","in_reply_to":"https://remote.example/posts/1","attachments":[{"url":"https://elektrine.com/uploads/a.jpg","media_type":"image/jpeg","alt":"Test photo"}]}"#.to_vec();
    let create_resp = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/api/admin/posts".into(),
            query: String::new(),
            headers: signed_admin_hdr(&tok, "POST", "/api/admin/posts", &create_body),
            body: create_body,
        })
        .await;
    assert_eq!(create_resp.status, 200);
    let created: SocialPost = serde_json::from_slice(&create_resp.body).unwrap();
    assert_eq!(created.attachments.len(), 1);
    assert_eq!(created.in_reply_to.as_deref(), Some("https://remote.example/posts/1"));

    // Firehose commit frame emitted
    assert_eq!(pds.firehose_ring.read().unwrap().len(), 1);

    // Edit post
    let edit_path = format!("/api/admin/posts/{}", created.rkey);
    let edit_body = br#"{"content":"Hello edited!"}"#.to_vec();
    let edit_resp = pds
        .handle(HttpRequest {
            method: "PATCH".into(),
            path: edit_path.clone(),
            query: String::new(),
            headers: signed_admin_hdr(&tok, "PATCH", &edit_path, &edit_body),
            body: edit_body,
        })
        .await;
    assert_eq!(edit_resp.status, 200);
    let edit_json: serde_json::Value = serde_json::from_slice(&edit_resp.body).unwrap();
    assert_eq!(edit_json["post"]["content"], "Hello edited!");
    assert!(edit_json["post"]["edited_at"].is_string());
    assert_eq!(pds.firehose_ring.read().unwrap().len(), 2);

    // Delete post
    let del_path = format!("/api/admin/posts/{}", created.rkey);
    let del_resp = pds
        .handle(HttpRequest {
            method: "DELETE".into(),
            path: del_path.clone(),
            query: String::new(),
            headers: signed_admin_hdr(&tok, "DELETE", &del_path, &[]),
            body: Vec::new(),
        })
        .await;
    assert_eq!(del_resp.status, 200);
    assert_eq!(pds.firehose_ring.read().unwrap().len(), 3);

    // Signed admin theme with avatar & banner updates Actor JSON
    let theme_body = br#"{"preset":"paper","title":"Alice Node","tagline":"Sovereign","avatar_url":"https://elektrine.com/uploads/av.png","banner_url":"https://elektrine.com/uploads/bn.png"}"#.to_vec();
    let ts = unix_now() as i64;
    let nonce = "n-theme-av-0001";
    let sig = crate::http::compute_admin_hmac_hex(
        &tok,
        "POST",
        "/api/admin/theme",
        ts,
        Some(nonce),
        &theme_body,
    )
    .unwrap();
    let theme_resp = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/api/admin/theme".into(),
            query: String::new(),
            headers: HashMap::from([
                ("authorization".into(), format!("Bearer {tok}")),
                ("x-elektrine-timestamp".into(), ts.to_string()),
                ("x-elektrine-nonce".into(), nonce.into()),
                ("x-elektrine-signature".into(), sig),
            ]),
            body: theme_body,
        })
        .await;
    assert_eq!(theme_resp.status, 200);

    let actor_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/users/alice".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    let actor_json: serde_json::Value = serde_json::from_slice(&actor_resp.body).unwrap();
    assert_eq!(actor_json["icon"]["url"], "https://elektrine.com/uploads/av.png");
    assert_eq!(actor_json["image"]["url"], "https://elektrine.com/uploads/bn.png");

    // Export & notifications endpoints
    let exp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/api/admin/export".into(),
            query: String::new(),
            headers: signed_admin_hdr(&tok, "GET", "/api/admin/export", &[]),
            body: Vec::new(),
        })
        .await;
    assert_eq!(exp.status, 200);
    let notif = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/api/admin/notifications".into(),
            query: String::new(),
            headers: signed_admin_hdr(&tok, "GET", "/api/admin/notifications", &[]),
            body: Vec::new(),
        })
        .await;
    assert_eq!(notif.status, 200);
}

#[tokio::test]
async fn social_pds_multi_user_members_webfinger_actor_did_posting_and_removal() {
    let pds = test_pds();
    let tok = pds.admin_token.clone();
    let auth_hdr = || HashMap::from([("authorization".into(), format!("Bearer {tok}"))]);

    // Add member "bob"
    let add_body = br#"{"handle":"bob","display_name":"Bob Builder","bio":"Testing multi-user PDS","avatar_url":"https://elektrine.com/uploads/bob.png"}"#.to_vec();
    let add_resp = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/api/admin/members".into(),
            query: String::new(),
            headers: signed_admin_hdr(&tok, "POST", "/api/admin/members", &add_body),
            body: add_body,
        })
        .await;
    assert_eq!(add_resp.status, 200);
    let add_json: serde_json::Value = serde_json::from_slice(&add_resp.body).unwrap();
    let bob_did = add_json["member"]["did"].as_str().unwrap().to_string();
    assert_eq!(bob_did, format!("did:web:{}:users:bob", pds.handle_domain));
    assert!(add_json["member"].get("rsa_private_pkcs8_b64").is_none());
    assert!(add_json["member"].get("p256_private_pkcs8_b64").is_none());

    // List members
    let list_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/api/admin/members".into(),
            query: String::new(),
            headers: signed_admin_hdr(&tok, "GET", "/api/admin/members", &[]),
            body: Vec::new(),
        })
        .await;
    assert_eq!(list_resp.status, 200);
    let list_json: serde_json::Value = serde_json::from_slice(&list_resp.body).unwrap();
    assert_eq!(list_json["members"].as_array().unwrap().len(), 1);

    // WebFinger for bob
    let wf_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/.well-known/webfinger".into(),
            query: format!("resource=acct:bob@{}", pds.handle_domain),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(wf_resp.status, 200);
    let wf_json: serde_json::Value = serde_json::from_slice(&wf_resp.body).unwrap();
    assert_eq!(wf_json["subject"], format!("acct:bob@{}", pds.handle_domain));

    // Member ActivityPub actor & DID doc have distinct keys
    let actor_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/users/bob".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(actor_resp.status, 200);
    let actor_json: serde_json::Value = serde_json::from_slice(&actor_resp.body).unwrap();
    assert_eq!(actor_json["preferredUsername"], "bob");
    assert_eq!(actor_json["name"], "Bob Builder");
    assert_ne!(
        actor_json["publicKey"]["publicKeyPem"].as_str().unwrap(),
        pds.identity.rsa_public_pem
    );

    let did_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/users/bob/did.json".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(did_resp.status, 200);
    let did_json: serde_json::Value = serde_json::from_slice(&did_resp.body).unwrap();
    assert_eq!(did_json["id"], bob_did);

    // ATProto resolveHandle & listRepos
    let res_handle = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.identity.resolveHandle".into(),
            query: format!("handle=bob.{}", pds.handle_domain),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(res_handle.status, 200);
    let res_json: serde_json::Value = serde_json::from_slice(&res_handle.body).unwrap();
    assert_eq!(res_json["did"], bob_did);

    let repos_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.sync.listRepos".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    let repos_json: serde_json::Value = serde_json::from_slice(&repos_resp.body).unwrap();
    assert_eq!(repos_json["repos"].as_array().unwrap().len(), 2);

    // Post as owner and as bob
    let owner_post = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/api/v1/statuses".into(),
            query: String::new(),
            headers: auth_hdr(),
            body: br#"{"status":"Owner post"}"#.to_vec(),
        })
        .await;
    assert_eq!(owner_post.status, 200);

    let bob_post = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/api/v1/statuses".into(),
            query: String::new(),
            headers: auth_hdr(),
            body: br#"{"status":"Bob post","author_handle":"bob"}"#.to_vec(),
        })
        .await;
    assert_eq!(bob_post.status, 200);
    let bob_post_json: serde_json::Value = serde_json::from_slice(&bob_post.body).unwrap();
    assert_eq!(
        bob_post_json["author_handle"],
        format!("@bob@{}", pds.handle_domain)
    );

    // Outbox & listRecords & getRepo separation
    let bob_outbox = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/users/bob/outbox".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(bob_outbox.status, 200);
    let outbox_json: serde_json::Value = serde_json::from_slice(&bob_outbox.body).unwrap();
    assert_eq!(outbox_json["totalItems"], 1);
    assert_eq!(
        outbox_json["orderedItems"][0]["actor"],
        format!("https://{}/users/bob", pds.domain)
    );

    let bob_records = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.repo.listRecords".into(),
            query: format!("repo={bob_did}"),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(bob_records.status, 200);
    let rec_json: serde_json::Value = serde_json::from_slice(&bob_records.body).unwrap();
    assert_eq!(rec_json["records"].as_array().unwrap().len(), 1);
    assert_eq!(rec_json["records"][0]["value"]["text"], "Bob post");

    let bob_car = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.sync.getRepo".into(),
            query: format!("did={bob_did}"),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(bob_car.status, 200);
    assert!(!bob_car.body.is_empty());

    // NodeInfo reports 2 users
    let ni_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/nodeinfo/2.0".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    let ni_json: serde_json::Value = serde_json::from_slice(&ni_resp.body).unwrap();
    assert_eq!(ni_json["usage"]["users"]["total"], 2);

    // Remove bob
    let del_resp = pds
        .handle(HttpRequest {
            method: "DELETE".into(),
            path: "/api/admin/members/bob".into(),
            query: String::new(),
            headers: signed_admin_hdr(&tok, "DELETE", "/api/admin/members/bob", &[]),
            body: Vec::new(),
        })
        .await;
    assert_eq!(del_resp.status, 200);

    // Removed member WebFinger 404s and posting as removed member fails
    let wf_after = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/.well-known/webfinger".into(),
            query: format!("resource=acct:bob@{}", pds.handle_domain),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(wf_after.status, 404);

    let bob_post_after = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/api/v1/statuses".into(),
            query: String::new(),
            headers: auth_hdr(),
            body: br#"{"status":"Nope","author_handle":"bob"}"#.to_vec(),
        })
        .await;
    assert_eq!(bob_post_after.status, 422);
}

#[tokio::test]
async fn atproto_pds_sync_and_repo_endpoints_share_deterministic_commit_cid_and_tids() {
    let pds = test_pds();
    let tok = pds.admin_token.clone();
    let auth_hdr = || HashMap::from([("authorization".into(), format!("Bearer {tok}"))]);

    // Create two posts via com.atproto.repo.createRecord
    let create1 = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/xrpc/com.atproto.repo.createRecord".into(),
            query: String::new(),
            headers: auth_hdr(),
            body: serde_json::to_vec(&serde_json::json!({
                "repo": pds.identity.did,
                "collection": "app.bsky.feed.post",
                "record": { "text": "First ATProto post" }
            }))
            .unwrap(),
        })
        .await;
    assert_eq!(create1.status, 200);
    let c1_json: serde_json::Value = serde_json::from_slice(&create1.body).unwrap();
    let uri1 = c1_json["uri"].as_str().unwrap().to_string();
    let rkey1 = uri1.rsplit('/').next().unwrap().to_string();
    assert!(crate::atproto::is_valid_tid(&rkey1));
    assert!(c1_json["commit"]["cid"].as_str().unwrap().starts_with("bafyrei"));
    assert!(crate::atproto::is_valid_tid(c1_json["commit"]["rev"].as_str().unwrap()));

    // Wrong collection rejected
    let bad_col = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/xrpc/com.atproto.repo.createRecord".into(),
            query: String::new(),
            headers: auth_hdr(),
            body: serde_json::to_vec(&serde_json::json!({
                "repo": pds.identity.did,
                "collection": "app.bsky.feed.like",
                "record": { "text": "Wrong collection" }
            }))
            .unwrap(),
        })
        .await;
    assert_eq!(bad_col.status, 400);

    let create2 = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/xrpc/com.atproto.repo.createRecord".into(),
            query: String::new(),
            headers: auth_hdr(),
            body: serde_json::to_vec(&serde_json::json!({
                "repo": pds.identity.did,
                "collection": "app.bsky.feed.post",
                "record": { "text": "Second ATProto post" }
            }))
            .unwrap(),
        })
        .await;
    assert_eq!(create2.status, 200);
    let c2_json: serde_json::Value = serde_json::from_slice(&create2.body).unwrap();
    let rkey2 = c2_json["uri"].as_str().unwrap().rsplit('/').next().unwrap().to_string();
    assert!(rkey2 > rkey1, "TIDs must be strictly monotonic");
    let latest_cid = c2_json["commit"]["cid"].as_str().unwrap().to_string();
    let latest_rev = c2_json["commit"]["rev"].as_str().unwrap().to_string();

    // describeRepo
    let desc = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.repo.describeRepo".into(),
            query: format!("repo={}", pds.identity.did),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(desc.status, 200);
    let desc_json: serde_json::Value = serde_json::from_slice(&desc.body).unwrap();
    assert_eq!(desc_json["did"], pds.identity.did);
    assert_eq!(desc_json["handle"], "alice.alice.org");
    assert_eq!(
        desc_json["didDoc"]["alsoKnownAs"],
        serde_json::json!(["at://alice.alice.org"])
    );
    assert_eq!(desc_json["handleIsCorrect"], true);

    // resolveHandle resolves <owner>.<handle_domain> and keeps bare domain alias
    let owner_resolve = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.identity.resolveHandle".into(),
            query: "handle=alice.alice.org".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(owner_resolve.status, 200);
    let owner_resolve_json: serde_json::Value =
        serde_json::from_slice(&owner_resolve.body).unwrap();
    assert_eq!(owner_resolve_json["did"], pds.identity.did);

    let legacy_resolve = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.identity.resolveHandle".into(),
            query: "handle=alice.org".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(legacy_resolve.status, 200);
    let legacy_resolve_json: serde_json::Value =
        serde_json::from_slice(&legacy_resolve.body).unwrap();
    assert_eq!(legacy_resolve_json["did"], pds.identity.did);

    // Underscore handles sanitize to DNS-valid hyphenated ATProto labels
    let dir = std::env::temp_dir().join(format!("pds-test-{}", uuid::Uuid::new_v4()));
    let underscore_pds = SocialPdsRuntime::new(
        "47dd0454cc2b.nodes.elektrine.net".into(),
        "47dd0454cc2b.nodes.elektrine.net".into(),
        "max_field".into(),
        "pds-admin-token".into(),
        5000,
        true,
        SealedStoreConfig {
            retention: RetentionMode::RamOnly,
            state_root: dir,
        },
        None,
    )
    .unwrap();
    assert_eq!(
        underscore_pds.owner_atproto_handle(),
        "max-field.47dd0454cc2b.nodes.elektrine.net"
    );

    // getRecord
    let rec = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.repo.getRecord".into(),
            query: format!(
                "repo={}&collection=app.bsky.feed.post&rkey={rkey1}",
                pds.identity.did
            ),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(rec.status, 200);
    let rec_json: serde_json::Value = serde_json::from_slice(&rec.body).unwrap();
    assert_eq!(rec_json["value"]["text"], "First ATProto post");

    // listRecords pagination & reverse
    let page1 = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.repo.listRecords".into(),
            query: format!(
                "repo={}&collection=app.bsky.feed.post&limit=1",
                pds.identity.did
            ),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(page1.status, 200);
    let p1_json: serde_json::Value = serde_json::from_slice(&page1.body).unwrap();
    assert_eq!(p1_json["records"].as_array().unwrap().len(), 1);
    assert_eq!(p1_json["records"][0]["value"]["text"], "Second ATProto post");
    let cursor = p1_json["cursor"].as_str().unwrap();

    let page2 = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.repo.listRecords".into(),
            query: format!(
                "repo={}&collection=app.bsky.feed.post&limit=1&cursor={cursor}",
                pds.identity.did
            ),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(page2.status, 200);
    let p2_json: serde_json::Value = serde_json::from_slice(&page2.body).unwrap();
    assert_eq!(p2_json["records"].as_array().unwrap().len(), 1);
    assert_eq!(p2_json["records"][0]["value"]["text"], "First ATProto post");

    // getRepoStatus, getLatestCommit, and listRepos all agree on exact commit CID & rev
    let status_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.sync.getRepoStatus".into(),
            query: format!("did={}", pds.identity.did),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(status_resp.status, 200);
    let status_json: serde_json::Value = serde_json::from_slice(&status_resp.body).unwrap();
    assert_eq!(status_json["active"], true);
    assert_eq!(status_json["rev"], latest_rev);

    let latest_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.sync.getLatestCommit".into(),
            query: format!("did={}", pds.identity.did),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(latest_resp.status, 200);
    let latest_json: serde_json::Value = serde_json::from_slice(&latest_resp.body).unwrap();
    assert_eq!(latest_json["cid"], latest_cid);
    assert_eq!(latest_json["rev"], latest_rev);

    let repos_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.sync.listRepos".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(repos_resp.status, 200);
    let repos_json: serde_json::Value = serde_json::from_slice(&repos_resp.body).unwrap();
    assert_eq!(repos_json["repos"][0]["head"], latest_cid);
    assert_eq!(repos_json["repos"][0]["rev"], latest_rev);
}

#[tokio::test]
async fn activitypub_post_activity_routes_multi_digest_and_shared_inbox_undo_follow() {
    let pds = test_pds();
    let tok = pds.admin_token.clone();
    let post = pds
        .create_post("Dereferenceable AP note".into(), None, None, "public".into())
        .unwrap();
    let post_path = post.id.strip_prefix("https://social.alice.org").unwrap();

    // GET /posts/:id with ActivityPub Accept returns Note JSON
    let note_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: post_path.into(),
            query: String::new(),
            headers: HashMap::from([("accept".into(), "application/activity+json".into())]),
            body: Vec::new(),
        })
        .await;
    assert_eq!(note_resp.status, 200);
    let note_json: serde_json::Value = serde_json::from_slice(&note_resp.body).unwrap();
    assert_eq!(note_json["type"], "Note");
    assert_eq!(note_json["id"], post.id);

    // GET /posts/:id/activity and /activities/:id return Create activity
    let act_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: format!("{post_path}/activity"),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(act_resp.status, 200);
    let act_json: serde_json::Value = serde_json::from_slice(&act_resp.body).unwrap();
    assert_eq!(act_json["type"], "Create");

    let uuid_part = post_path.rsplit('/').next().unwrap();
    let act2_resp = pds
        .handle(HttpRequest {
            method: "GET".into(),
            path: format!("/activities/{uuid_part}"),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(act2_resp.status, 200);

    // Add member "bob", have remote actor Follow and then Undo Follow via shared /inbox
    // using lowercase multi-algorithm Digest header (sha-256=..., sha-512=...).
    let add_body = br#"{"handle":"bob","display_name":"Bob"}"#.to_vec();
    assert_eq!(
        pds.handle(HttpRequest {
            method: "POST".into(),
            path: "/api/admin/members".into(),
            query: String::new(),
            headers: signed_admin_hdr(&tok, "POST", "/api/admin/members", &add_body),
            body: add_body,
        })
        .await
        .status,
        200
    );

    let (remote_sk, remote_pem) = generate_rsa_2048_spki_keypair().unwrap();
    let key_id = "https://remote.example/users/carol#main-key";
    pds.state
        .write()
        .unwrap()
        .cached_actor_keys
        .insert(key_id.to_string(), CachedActorKey::RsaPem(remote_pem));

    let sign_inbox = |body: &[u8]| {
        let digest = format!(
            "sha-256={}, sha-512=AAAA",
            BASE64.encode(&Sha256::digest(body))
        );
        let date = format_http_date(unix_now());
        let host = "social.alice.org";
        let signing_str = format!(
            "(request-target): post /inbox\nhost: {host}\ndate: {date}\ndigest: {digest}"
        );
        let signer = RsaSigningKey::<Sha256>::new(remote_sk.clone());
        let sig = BASE64.encode(&signer.sign(signing_str.as_bytes()).to_bytes());
        HashMap::from([
            ("host".into(), host.into()),
            ("date".into(), date),
            ("digest".into(), digest),
            (
                "signature".into(),
                format!(
                    "keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig}\""
                ),
            ),
        ])
    };

    let follow_body = br#"{"type":"Follow","actor":"https://remote.example/users/carol","object":"https://social.alice.org/users/bob"}"#.to_vec();
    let follow_resp = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/inbox".into(),
            query: String::new(),
            headers: sign_inbox(&follow_body),
            body: follow_body,
        })
        .await;
    assert_eq!(follow_resp.status, 202);
    assert!(
        pds.state
            .read()
            .unwrap()
            .members
            .get("bob")
            .unwrap()
            .followers
            .contains("https://remote.example/users/carol")
    );

    let undo_body = br#"{"type":"Undo","actor":"https://remote.example/users/carol","object":{"type":"Follow","actor":"https://remote.example/users/carol","object":"https://social.alice.org/users/bob"}}"#.to_vec();
    let undo_resp = pds
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/inbox".into(),
            query: String::new(),
            headers: sign_inbox(&undo_body),
            body: undo_body,
        })
        .await;
    assert_eq!(undo_resp.status, 202);
    assert!(
        !pds.state
            .read()
            .unwrap()
            .members
            .get("bob")
            .unwrap()
            .followers
            .contains("https://remote.example/users/carol")
    );
}

#[tokio::test]
async fn social_pds_persists_live_theme_and_blobs_across_sealed_nvme_restart() {
    let dir = std::env::temp_dir().join(format!("pds-persist-{}", uuid::Uuid::new_v4()));
    let env_theme = ThemeConfig::from_json_slice(br#"{"preset":"noir","title":"Boot Social"}"#).unwrap();
    let tok = "pds-admin-token".to_string();
    let uploaded_cid: String;

    {
        let store = SealedStoreConfig {
            retention: RetentionMode::SealedNvme,
            state_root: dir.clone(),
        };
        let pds = Arc::new(
            SocialPdsRuntime::new(
                "social.alice.org".into(),
                "alice.org".into(),
                "alice".into(),
                tok.clone(),
                5000,
                true,
                store,
                Some(env_theme.clone()),
            )
            .unwrap(),
        );
        assert_eq!(pds.state.read().unwrap().theme.title, "Boot Social");

        let theme_body = br#"{"preset":"paper","title":"Live Social Title"}"#.to_vec();
        let tr = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/api/admin/theme".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "POST", "/api/admin/theme", &theme_body),
                body: theme_body,
            })
            .await;
        assert_eq!(tr.status, 200);

        let blob_resp = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/xrpc/com.atproto.repo.uploadBlob".into(),
                query: String::new(),
                headers: HashMap::from([
                    ("authorization".into(), format!("Bearer {tok}")),
                    ("content-type".into(), "image/png".into()),
                ]),
                body: b"\x89PNG\r\n\x1a\npersist-blob".to_vec(),
            })
            .await;
        assert_eq!(blob_resp.status, 200);
        let bj: serde_json::Value = serde_json::from_slice(&blob_resp.body).unwrap();
        uploaded_cid = bj["blob"]["ref"]["$link"].as_str().unwrap().to_string();
    }

    // Restart with same SealedNvme root and boot env_theme
    let store2 = SealedStoreConfig {
        retention: RetentionMode::SealedNvme,
        state_root: dir.clone(),
    };
    let pds2 = Arc::new(
        SocialPdsRuntime::new(
            "social.alice.org".into(),
            "alice.org".into(),
            "alice".into(),
            tok,
            5000,
            true,
            store2,
            Some(env_theme),
        )
        .unwrap(),
    );
    assert_eq!(pds2.state.read().unwrap().theme.title, "Live Social Title");

    let get_blob = pds2
        .handle(HttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.sync.getBlob".into(),
            query: format!("cid={uploaded_cid}"),
            headers: HashMap::new(),
            body: Vec::new(),
        })
        .await;
    assert_eq!(get_blob.status, 200);
    assert_eq!(get_blob.body, b"\x89PNG\r\n\x1a\npersist-blob");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn social_pds_blocks_cross_host_and_ssrf_actor_inboxes() {
    let rt = test_pds();

    // 1. Direct SSRF / private / loopback / metadata / non-HTTPS actor URIs return None (never fallback!).
    for bad_actor in [
        "http://mastodon.social/users/alice",
        "https://127.0.0.1/users/alice",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/users/alice",
        "https://[::1]/users/alice",
        "https://localhost/users/alice",
        "https://internal.local/users/alice",
        "https://mastodon.social:8080/users/alice",
    ] {
        assert_eq!(
            rt.resolve_remote_actor_inbox(bad_actor, true).await,
            None,
            "SSRF/non-HTTPS actor URI {bad_actor} must return None"
        );
    }

    // 2. Malicious remote actor document pointing `inbox` at a different host MUST fail closed.
    let cross_host_inbox_doc = serde_json::json!({
        "id": "https://attacker.example/users/evil",
        "inbox": "https://victim.example/admin/webhook",
        "endpoints": {
            "sharedInbox": "https://attacker.example/inbox"
        }
    });
    assert!(
        SocialPdsRuntime::extract_validated_actor_inboxes(
            "https://attacker.example/users/evil",
            &cross_host_inbox_doc
        )
        .is_err(),
        "cross-host inbox must be rejected"
    );

    // 3. Cross-host `sharedInbox` must be dropped while keeping valid same-host `inbox`.
    let cross_host_shared_doc = serde_json::json!({
        "id": "https://attacker.example/users/evil",
        "inbox": "https://attacker.example/users/evil/inbox",
        "endpoints": {
            "sharedInbox": "https://victim.example/shared-inbox"
        }
    });
    let (inbox, shared) = SocialPdsRuntime::extract_validated_actor_inboxes(
        "https://attacker.example/users/evil",
        &cross_host_shared_doc,
    )
    .unwrap();
    assert_eq!(inbox, "https://attacker.example/users/evil/inbox");
    assert_eq!(shared, None);

    // 4. Private/metadata IP literal in `inbox` or non-HTTPS `inbox` MUST fail closed.
    let metadata_doc = serde_json::json!({
        "id": "https://attacker.example/users/evil",
        "inbox": "https://169.254.169.254/latest/meta-data/"
    });
    assert!(
        SocialPdsRuntime::extract_validated_actor_inboxes(
            "https://attacker.example/users/evil",
            &metadata_doc
        )
        .is_err()
    );
    let http_doc = serde_json::json!({
        "id": "https://attacker.example/users/evil",
        "inbox": "http://attacker.example/users/evil/inbox"
    });
    assert!(
        SocialPdsRuntime::extract_validated_actor_inboxes(
            "https://attacker.example/users/evil",
            &http_doc
        )
        .is_err()
    );

    // 5. Valid same-host inbox and sharedInbox succeed.
    let valid_doc = serde_json::json!({
        "id": "https://peer.example/users/alice",
        "inbox": "https://peer.example/users/alice/inbox",
        "endpoints": {
            "sharedInbox": "https://peer.example/inbox"
        }
    });
    let (ok_inbox, ok_shared) = SocialPdsRuntime::extract_validated_actor_inboxes(
        "https://peer.example/users/alice",
        &valid_doc,
    )
    .unwrap();
    assert_eq!(ok_inbox, "https://peer.example/users/alice/inbox");
    assert_eq!(ok_shared.as_deref(), Some("https://peer.example/inbox"));
}

#[tokio::test]
async fn social_pds_extracts_object_actor_uri_and_validates_admin_interact() {
    let note_doc = serde_json::json!({
        "id": "https://peer.example/users/alice/statuses/123",
        "type": "Note",
        "attributedTo": "https://peer.example/users/alice"
    });
    let (obj_id, actor_uri) = SocialPdsRuntime::extract_object_actor_uri(
        "https://peer.example/users/alice/statuses/123",
        &note_doc,
    )
    .unwrap();
    assert_eq!(obj_id, "https://peer.example/users/alice/statuses/123");
    assert_eq!(actor_uri, "https://peer.example/users/alice");

    // Array / object attributedTo is supported.
    let arr_doc = serde_json::json!({
        "id": "https://peer.example/notes/456",
        "type": "Note",
        "attributedTo": [{"type": "Person", "id": "https://peer.example/users/bob"}]
    });
    let (_, actor_uri2) =
        SocialPdsRuntime::extract_object_actor_uri("https://peer.example/notes/456", &arr_doc)
            .unwrap();
    assert_eq!(actor_uri2, "https://peer.example/users/bob");

    // Cross-host attributedTo is rejected to prevent SSRF.
    let evil_doc = serde_json::json!({
        "id": "https://attacker.example/notes/1",
        "type": "Note",
        "attributedTo": "https://victim.example/users/admin"
    });
    assert!(
        SocialPdsRuntime::extract_object_actor_uri("https://attacker.example/notes/1", &evil_doc)
            .is_err()
    );

    // POST /api/admin/interact rejects cross-host explicit inbox and SSRF target URLs.
    let rt = test_pds();
    let cross_host_body = serde_json::to_vec(&serde_json::json!({
        "action": "like",
        "target": "https://peer.example/users/alice/statuses/123",
        "inbox": "https://victim.example/inbox"
    }))
    .unwrap();
    let r1 = rt
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/api/admin/interact".into(),
            query: String::new(),
            headers: signed_admin_hdr(&rt.admin_token, "POST", "/api/admin/interact", &cross_host_body),
            body: cross_host_body,
        })
        .await;
    assert_eq!(r1.status, 422);

    let ssrf_body = serde_json::to_vec(&serde_json::json!({
        "action": "like",
        "target": "https://127.0.0.1/notes/1"
    }))
    .unwrap();
    let r2 = rt
        .handle(HttpRequest {
            method: "POST".into(),
            path: "/api/admin/interact".into(),
            query: String::new(),
            headers: signed_admin_hdr(&rt.admin_token, "POST", "/api/admin/interact", &ssrf_body),
            body: ssrf_body,
        })
        .await;
    assert_eq!(r2.status, 422);
}

#[tokio::test]
async fn social_pds_admin_config_reports_reboot_required_for_handle_changes_and_applies_on_restart() {
    let dir = std::env::temp_dir().join(format!("pds-handle-{}", uuid::Uuid::new_v4()));
    let tok = "pds-handle-tok".to_string();

    {
        let store = SealedStoreConfig {
            retention: RetentionMode::SealedNvme,
            state_root: dir.clone(),
        };
        let pds = Arc::new(
            SocialPdsRuntime::new(
                "social.alice.org".into(),
                "alice.org".into(),
                "alice".into(),
                tok.clone(),
                5000,
                true,
                store,
                None,
            )
            .unwrap(),
        );

        let body = serde_json::to_vec(&serde_json::json!({
            "char_limit": 2000,
            "handle": "alice2",
            "handle_domain": "newalice.org"
        }))
        .unwrap();
        let resp = pds
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/api/admin/config".into(),
                query: String::new(),
                headers: signed_admin_hdr(&tok, "POST", "/api/admin/config", &body),
                body,
            })
            .await;
        assert_eq!(resp.status, 200);
        let j: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(j["char_limit"], 2000);
        assert_eq!(j["reboot_required"], true);
        assert_eq!(j["reboot_required_fields"], serde_json::json!(["handle", "handle_domain"]));
    }

    // Restarting SealedNvme runtime with updated handle & handle_domain applies them cleanly.
    let store2 = SealedStoreConfig {
        retention: RetentionMode::SealedNvme,
        state_root: dir.clone(),
    };
    let pds2 = SocialPdsRuntime::new(
        "social.alice.org".into(),
        "newalice.org".into(),
        "alice2".into(),
        tok,
        5000,
        true,
        store2,
        None,
    )
    .unwrap();
    assert_eq!(pds2.identity.handle, "alice2");
    assert_eq!(pds2.identity.did, "did:web:newalice.org");
    assert_eq!(pds2.handle_domain, "newalice.org");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn low08_defederation_extract_host_matches_canonical_url_parser_with_query_and_fragment() {
    // Query-string and fragment URIs without a trailing slash must extract the exact
    // canonical host (matching crate::ssrf::parse_https_url), never "blocked.example?q=1".
    assert_eq!(
        extract_host_from_https("https://blocked.example?foo=bar").as_deref(),
        Some("blocked.example")
    );
    assert_eq!(
        extract_host_from_https("https://Blocked.Example:8443?foo=bar#main-key").as_deref(),
        Some("blocked.example")
    );
    assert_eq!(
        extract_host_from_https("https://blocked.example#main-key").as_deref(),
        Some("blocked.example")
    );
    // Forbidden hosts / non-HTTPS / userinfo URLs must be rejected (None).
    assert_eq!(extract_host_from_https("http://blocked.example/actor"), None);
    assert_eq!(extract_host_from_https("https://user@blocked.example/actor"), None);
    assert_eq!(extract_host_from_https("https://localhost/actor"), None);

    // End-to-end inbox defederation check rejects a blocked domain even with `?bypass=1#main-key`.
    let pds = test_pds();
    pds.state
        .write()
        .unwrap()
        .blocked_domains
        .insert("blocked.example".to_string());

    let body = br#"{"type":"Follow","actor":"https://blocked.example?x=1"}"#;
    let digest = format!("SHA-256={}", BASE64.encode(&Sha256::digest(body)));
    let date = format_http_date(unix_now());
    let mut headers = HashMap::new();
    headers.insert("host".to_string(), pds.domain.clone());
    headers.insert("date".to_string(), date);
    headers.insert("digest".to_string(), digest);
    headers.insert(
        "signature".to_string(),
        r#"keyId="https://blocked.example?bypass=1#main-key",algorithm="rsa-sha256",headers="(request-target) host date digest",signature="AAAA""#.to_string(),
    );
    let req = HttpRequest {
        method: "POST".to_string(),
        path: "/inbox".to_string(),
        query: String::new(),
        headers,
        body: body.to_vec(),
    };
    let err = pds
        .verify_inbound_activity(&req)
        .await
        .err()
        .expect("query-string keyId on defederated domain must be rejected");
    assert!(
        err.contains("defederated"),
        "expected defederated error, got: {err}"
    );
}
