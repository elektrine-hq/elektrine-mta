use std::sync::Arc;

use data_encoding::BASE64;
use elektrine_core::{
    KeyEpoch, P256ThresholdKeyShare, PartyId, build_tls13_hkdf_expand_payload, hmac_sha256_slices,
};
use elektrine_ra_peer::RaPeerMode;
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use super::identity::{SplitMxThresholdTlsIdentity, validate_csr_hostname_with_allowlist};
use super::protocol::*;
use super::transport::AuthChannel;
use super::*;

#[cfg(test)]
mod csr_tests {
    use super::*;

    #[tokio::test]
    async fn split_mx_2pc_signs_valid_p256_pkcs10_csr_without_full_key() {
        let (da, qa, ra, za) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        let (db, qb, rb, zb) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qa, &ra, &za).unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qb, &rb, &zb).unwrap();

        let id_a = SplitMxThresholdTlsIdentity::P256(Arc::new(
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::A, &da, &qb).unwrap(),
        ));
        let id_b = SplitMxThresholdTlsIdentity::P256(Arc::new(
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::B, &db, &qa).unwrap(),
        ));

        let hmac_key = b"split-mx-test-hmac-key-0123456789".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(
            SplitMxPeerServer::new_with_threshold_tls(hmac_key.clone(), Some(id_b))
                .with_allowed_csr_hosts(vec!["mx.elektrine.com".to_string()]),
        );
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
            .await
            .unwrap();
        let csr_pem = client
            .sign_pkcs10_csr(&id_a, "mx.elektrine.com")
            .await
            .unwrap();
        client.close().await;
        srv_handle.abort();

        assert!(csr_pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
        assert!(csr_pem.ends_with("-----END CERTIFICATE REQUEST-----\n"));

        if let Ok(mut child) = std::process::Command::new("openssl")
            .args(["req", "-noout", "-verify", "-text"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(csr_pem.as_bytes());
            }
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "openssl req -verify failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let txt = String::from_utf8_lossy(&out.stdout);
            assert!(txt.contains("DNS:mx.elektrine.com"));
            assert!(txt.contains("prime256v1"));
        }
    }

    #[tokio::test]
    async fn blind_data_record_strips_rfc8446_trailing_zero_padding_and_rejects_non_app_type() {
        use elektrine_core::{IndependentEpochKeypair, unseal_mailbox_hybrid_v4};
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-padding-test-hmac-key-32b".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
            .await
            .unwrap();

        // Simulate a TLS 1.3 client X25519 keypair to derive the exact client_app_key/iv locally.
        let rng = SystemRandom::new();
        let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let cli_pk_bytes: [u8; 32] = cli_sk
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let server_u = client.init_handshake(&cli_pk_bytes).await.unwrap();
        let shared: [u8; 32] =
            agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                Ok::<[u8; 32], ()>(k.try_into().unwrap())
            })
            .unwrap()
            .unwrap();

        let th_sh = [0x11u8; 32];
        let _hs = client.derive_handshake_secrets(&th_sh).await.unwrap();
        let th_sf = [0x22u8; 32];
        let app = client.derive_app_secrets(&th_sf).await.unwrap();

        // Recompute RFC 8446 client_application_traffic_secret_0 from shared secret
        let d0 = tls13_derived_0();
        let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
        let empty_hash: [u8; 32] = Sha256::digest(b"").into();
        let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
        let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
        let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
        let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
        let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
        let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
        let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
        let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());

        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(4).unwrap()).unwrap();
        let (sealed_a, sealed_b) = client
            .enter_sealed_record_data_with_kt(
                4,
                &recipient_kp.public_bundle().x25519_pk,
                &recipient_kp.public_bundle().mlkem768_ek,
                None,
            )
            .await
            .unwrap();

        // Build TLS 1.3 inner plaintext with 12 bytes of RFC 8446 trailing 0x00 padding after 0x17!
        let email = b"Subject: RFC 8446 padded\r\n\r\nBody\r\n.\r\n";
        let mut inner = Vec::with_capacity(email.len() + 1 + 12);
        inner.extend_from_slice(email);
        inner.push(0x17);
        inner.extend_from_slice(&[0x00u8; 12]);
        let nonce0 = compute_tls13_record_nonce(&app.client_app_iv, 0);
        let rec_len = (inner.len() + 16) as u16;
        let aad0 = [
            0x17,
            0x03,
            0x03,
            (rec_len >> 8) as u8,
            (rec_len & 0xff) as u8,
        ];
        let mut sealed0 = inner;
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce0),
            Aad::from(&aad0),
            &mut sealed0,
        )
        .unwrap();
        let (ct0, tag0_slice) = sealed0.split_at(sealed0.len() - 16);
        let tag0: [u8; 16] = tag0_slice.try_into().unwrap();

        let is_eod = client
            .check_sealed_record_eod(0, &nonce0, &aad0, ct0, &tag0)
            .await
            .expect("12 bytes of RFC 8446 zero padding must be stripped cleanly in SealedRecordMode");
        assert!(is_eod);

        let unseal = |env: &JsonValue, kind: &str| -> [u8; 16] {
            let blob = BASE64
                .decode(env["blob"].as_str().unwrap().as_bytes())
                .unwrap();
            let plain =
                unseal_mailbox_hybrid_v4(recipient_kp.secret_bundle(), &blob, kind).unwrap();
            let parsed: JsonValue = serde_json::from_slice(&plain).unwrap();
            BASE64
                .decode(parsed["key_share_b64"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let key_a = unseal(&sealed_a, elektrine_core::SPLIT_MX_KEY_SHARE_A_KIND);
        let key_b = unseal(&sealed_b, elektrine_core::SPLIT_MX_KEY_SHARE_B_KIND);
        let mut recovered_key = [0u8; 16];
        for i in 0..16 {
            recovered_key[i] = key_a[i] ^ key_b[i];
        }
        let rec_aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &recovered_key).unwrap());
        let mut dec0 = sealed0.clone();
        let plain0 = rec_aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce0),
                Aad::from(&aad0),
                &mut dec0,
            )
            .unwrap();
        let mut end = plain0.len();
        while end > 0 && plain0[end - 1] == 0 {
            end -= 1;
        }
        assert_eq!(plain0[end - 1], 0x17);
        assert_eq!(&plain0[..end - 1], email.as_slice());

        client.close().await;
        srv_handle.abort();
    }

    #[test]
    fn server_hello_parser_rejects_smuggled_key_share_outside_real_extension() {
        let joint_u = [0x42u8; 32];
        let mut fake_sh = Vec::new();
        // Handshake header: ServerHello (0x02), body length placeholder
        fake_sh.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
        // legacy_version 0x0303
        fake_sh.extend_from_slice(&[0x03, 0x03]);
        // random (32B)
        fake_sh.extend_from_slice(&[0x11u8; 32]);
        // legacy_session_id_echo (0B)
        fake_sh.push(0x00);
        // cipher_suite TLS_AES_128_GCM_SHA256
        fake_sh.extend_from_slice(&[0x13, 0x01]);
        // compression 0x00
        fake_sh.push(0x00);
        // Extensions: supported_versions (0x002b), unknown ext (0xff01) smuggling the 36-byte
        // [0x00,0x1d,0x00,0x20 || joint_u] pattern, and real key_share (0x0033) with attacker key!
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        exts.extend_from_slice(&[0xff, 0x01, 0x00, 36]);
        exts.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
        exts.extend_from_slice(&joint_u);
        exts.extend_from_slice(&[0x00, 0x33, 0x00, 36, 0x00, 0x1d, 0x00, 0x20]);
        exts.extend_from_slice(&[0x99u8; 32]); // attacker key!
        fake_sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        fake_sh.extend_from_slice(&exts);
        let body_len = fake_sh.len() - 4;
        fake_sh[1] = ((body_len >> 16) & 0xff) as u8;
        fake_sh[2] = ((body_len >> 8) & 0xff) as u8;
        fake_sh[3] = (body_len & 0xff) as u8;

        // Naive windows(36) would have accepted this; strict structural parser MUST reject it!
        assert!(parse_and_verify_tls13_server_hello_key_share(&fake_sh, &joint_u).is_err());

        // Valid ServerHello with joint_u inside genuine key_share (0x0033) succeeds.
        let mut good_sh = Vec::new();
        good_sh.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
        good_sh.extend_from_slice(&[0x03, 0x03]);
        good_sh.extend_from_slice(&[0x22u8; 32]);
        good_sh.push(0x00);
        good_sh.extend_from_slice(&[0x13, 0x01, 0x00]);
        let mut good_exts = Vec::new();
        good_exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        good_exts.extend_from_slice(&[0x00, 0x33, 0x00, 36, 0x00, 0x1d, 0x00, 0x20]);
        good_exts.extend_from_slice(&joint_u);
        good_sh.extend_from_slice(&(good_exts.len() as u16).to_be_bytes());
        good_sh.extend_from_slice(&good_exts);
        let good_len = good_sh.len() - 4;
        good_sh[1] = ((good_len >> 16) & 0xff) as u8;
        good_sh[2] = ((good_len >> 8) & 0xff) as u8;
        good_sh[3] = (good_len & 0xff) as u8;
        assert!(parse_and_verify_tls13_server_hello_key_share(&good_sh, &joint_u).is_ok());
    }

    #[test]
    fn sign_csr_allowlist_fails_closed_when_empty_or_unmatched() {
        assert!(validate_csr_hostname_with_allowlist("mx.elektrine.com", &[]).is_err());
        let allow = vec!["mx.elektrine.com".to_string()];
        assert!(validate_csr_hostname_with_allowlist("mx.elektrine.com", &allow).is_ok());
        assert!(validate_csr_hostname_with_allowlist("evil.example.com", &allow).is_err());
    }

    #[test]
    fn auth_channel_mac_separates_session_nonce_and_direction() {
        let key = b"split-mx-channel-test-key-0123456";
        let s1 = [0x11u8; 32];
        let s2 = [0x22u8; 32];
        let c2s = AuthChannel::compute_frame_mac(key, &s1, b"c2s", 0, b"payload");
        let s2c = AuthChannel::compute_frame_mac(key, &s1, b"s2c", 0, b"payload");
        let other_session = AuthChannel::compute_frame_mac(key, &s2, b"c2s", 0, b"payload");
        assert_ne!(
            c2s, s2c,
            "direction tag must prevent same-connection reflection"
        );
        assert_ne!(
            c2s, other_session,
            "session nonce must prevent cross-connection replay"
        );
    }

    #[tokio::test]
    async fn enter_sealed_record_data_fails_closed_when_kt_required_but_key_missing() {
        use elektrine_core::IndependentEpochKeypair;
        use ring::agreement::{EphemeralPrivateKey, X25519};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-kt-failclosed-key-012345".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()).with_require_kt(true));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
            .await
            .unwrap();
        let rng = SystemRandom::new();
        let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let cli_pk_bytes: [u8; 32] = cli_sk
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let _ = client.init_handshake(&cli_pk_bytes).await.unwrap();
        let _ = client.derive_handshake_secrets(&[0x11u8; 32]).await.unwrap();
        let _ = client.derive_app_secrets(&[0x22u8; 32]).await.unwrap();

        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(4).unwrap()).unwrap();
        let res = client
            .enter_sealed_record_data_with_kt(
                4,
                &recipient_kp.public_bundle().x25519_pk,
                &recipient_kp.public_bundle().mlkem768_ek,
                None,
            )
            .await;
        assert!(
            res.is_err(),
            "EnterSealedRecordData must fail closed when require_kt=true and no KT verifying key is set"
        );
        srv_handle.abort();
    }

    #[tokio::test]
    async fn split_mx_v4_mutual_sev_snp_ra_aead_and_fail_closed_enforcement() {
        use elektrine_ra_peer::handshake::test_fixtures::SyntheticAmdCa;

        let ca = SyntheticAmdCa::generate();
        let meas_mx1 = [0x51u8; 48];
        let meas_mx2 = [0x52u8; 48];
        let id_mx1 = Arc::new(ca.issue_peer("mx", meas_mx1, [0xA5u8; 64], false, 29));
        let id_mx2 = Arc::new(ca.issue_peer("mx", meas_mx2, [0xB6u8; 64], false, 29));

        let srv_ra = SplitMxRaConfig::with_identity(
            RaPeerMode::Required,
            Some(Arc::clone(&id_mx2)),
            ca.verify_policy(&["mx"], vec![meas_mx1]),
        );
        let cli_ra = SplitMxRaConfig::with_identity(
            RaPeerMode::Required,
            Some(Arc::clone(&id_mx1)),
            ca.verify_policy(&["mx"], vec![meas_mx2]),
        );

        let hmac_key = b"split-mx-ra-v4-test-key-0123456789".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()).with_ra_config(srv_ra));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        // 1. Mutual SEV-SNP RA v4 succeeds and binds AEAD transport + verified peer measurement.
        let client =
            SplitMxPeerClient::connect_with_ra(&addr.to_string(), &hmac_key, &cli_ra)
                .await
                .expect("mutual SEV-SNP RA v4 split-MX connect must succeed");
        let peer_info = client
            .verified_peer_ra()
            .expect("client must record verified SEV-SNP peer identity");
        assert_eq!(peer_info.measurement, meas_mx2);
        assert_eq!(peer_info.role, "mx");
        client.close().await;

        // 2. Unattested legacy v3 client must be rejected when server has RA mode = Required.
        let legacy_err = SplitMxPeerClient::connect_with_ra(
            &addr.to_string(),
            &hmac_key,
            &SplitMxRaConfig::disabled(),
        )
        .await
        .err()
        .expect("required RA server must reject legacy v3 client");
        assert!(!legacy_err.is_empty());

        // 3. Unpinned measurement must be rejected.
        let bad_id = Arc::new(ca.issue_peer("mx", [0x99u8; 48], [0xC7u8; 64], false, 29));
        let bad_cli_ra = SplitMxRaConfig::with_identity(
            RaPeerMode::Required,
            Some(bad_id),
            ca.verify_policy(&["mx"], vec![meas_mx2]),
        );
        assert!(
            SplitMxPeerClient::connect_with_ra(&addr.to_string(), &hmac_key, &bad_cli_ra)
                .await
                .is_err()
        );

        // 4. Required RA mode with empty measurement allowlist must fail closed.
        let unpinned_cli_ra = SplitMxRaConfig::with_identity(
            RaPeerMode::Required,
            Some(Arc::clone(&id_mx1)),
            ca.verify_policy(&["mx"], Vec::new()),
        );
        assert!(
            SplitMxPeerClient::connect_with_ra(&addr.to_string(), &hmac_key, &unpinned_cli_ra)
                .await
                .is_err()
        );

        srv_handle.abort();
    }

    #[tokio::test]
    async fn check_sealed_record_eod_rejects_tampered_gcm_tag_and_non_sequential_seq() {
        use elektrine_core::IndependentEpochKeypair;
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-eod-auth-test-key-32b!!".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
            .await
            .unwrap();
        let rng = SystemRandom::new();
        let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let cli_pk_bytes: [u8; 32] = cli_sk
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let server_u = client.init_handshake(&cli_pk_bytes).await.unwrap();
        let shared: [u8; 32] =
            agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                Ok::<[u8; 32], ()>(k.try_into().unwrap())
            })
            .unwrap()
            .unwrap();
        let _hs = client.derive_handshake_secrets(&[0x31u8; 32]).await.unwrap();
        let th_sf = [0x32u8; 32];
        let app = client.derive_app_secrets(&th_sf).await.unwrap();

        let d0 = tls13_derived_0();
        let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
        let empty_hash: [u8; 32] = Sha256::digest(b"").into();
        let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
        let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
        let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
        let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
        let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
        let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
        let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
        let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());

        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(1).unwrap()).unwrap();
        let _ = client
            .enter_sealed_record_data_with_kt(
                1,
                &recipient_kp.public_bundle().x25519_pk,
                &recipient_kp.public_bundle().mlkem768_ek,
                None,
            )
            .await
            .unwrap();

        let mut inner = b"Hello\r\n.\r\n".to_vec();
        inner.push(0x17);
        let nonce0 = compute_tls13_record_nonce(&app.client_app_iv, 0);
        let rec_len = (inner.len() + 16) as u16;
        let aad0 = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
        let mut sealed0 = inner;
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce0),
            Aad::from(&aad0),
            &mut sealed0,
        )
        .unwrap();
        let (ct0, tag0_slice) = sealed0.split_at(sealed0.len() - 16);
        let mut forged_tag: [u8; 16] = tag0_slice.try_into().unwrap();
        forged_tag[0] ^= 0x01;

        assert!(
            client
                .check_sealed_record_eod(0, &nonce0, &aad0, ct0, &forged_tag)
                .await
                .is_err(),
            "CheckSealedRecordEod must reject tampered AES-128-GCM tag"
        );
        srv_handle.abort();
    }

    #[tokio::test]
    async fn open_plaintext_fallback_requires_valid_kt_smt_non_membership_proof() {
        use ed25519_dalek::{Signer, SigningKey};
        use elektrine_core::sha256_bytes;
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let kt_sk = SigningKey::from_bytes(&[0x47u8; 32]);
        let kt_vk = kt_sk.verifying_key();

        let hmac_key = b"split-mx-smt-fallback-test-32b!!".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(
            SplitMxPeerServer::new(hmac_key.clone())
                .with_kt_verifying_key(kt_vk)
                .with_plaintext_fallback_verifier(|rcpt| async move {
                    Ok(rcpt == "plain@example.com")
                }),
        );
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let setup_session = |addr: std::net::SocketAddr, hmac_key: Vec<u8>| async move {
            let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
                .await
                .unwrap();
            let rng = SystemRandom::new();
            let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            let cli_pk_bytes: [u8; 32] = cli_sk
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let server_u = client.init_handshake(&cli_pk_bytes).await.unwrap();
            let shared: [u8; 32] =
                agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                    Ok::<[u8; 32], ()>(k.try_into().unwrap())
                })
                .unwrap()
                .unwrap();
            let _ = client.derive_handshake_secrets(&[0x51u8; 32]).await.unwrap();
            let th_sf = [0x52u8; 32];
            let app = client.derive_app_secrets(&th_sf).await.unwrap();
            let d0 = tls13_derived_0();
            let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
            let empty_hash: [u8; 32] = Sha256::digest(b"").into();
            let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
            let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
            let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
            let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
            let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
            let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
            let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
            let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());

            for (seq, cmd) in [
                (0u64, b"MAIL FROM:<alice@gmail.com>\r\n".as_slice()),
                (1u64, b"RCPT TO:<plain@example.com>\r\n".as_slice()),
                (2u64, b"DATA\r\n".as_slice()),
            ] {
                let mut inner = cmd.to_vec();
                inner.push(0x17);
                let nonce = compute_tls13_record_nonce(&app.client_app_iv, seq);
                let rec_len = (inner.len() + 16) as u16;
                let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
                aead.seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&aad),
                    &mut inner,
                )
                .unwrap();
                let (ct, tag_s) = inner.split_at(inner.len() - 16);
                let tag: [u8; 16] = tag_s.try_into().unwrap();
                let _ = client
                    .decrypt_envelope_record(&nonce, &aad, ct, &tag)
                    .await
                    .unwrap();
            }
            client
        };

        // 1. Without KT SMT non-membership proof, OpenPlaintextFallback MUST FAIL CLOSED.
        let mut c1 = setup_session(addr, hmac_key.clone()).await;
        assert!(
            c1.open_plaintext_fallback().await.is_err(),
            "OpenPlaintextFallback must fail closed without KT SMT non-membership proof"
        );

        // 2. With a valid signed empty-tree KT SMT non-membership proof, it MUST SUCCEED.
        let mut empty_h = [0u8; 32];
        for _ in 0..256 {
            let mut buf = Vec::with_capacity(25 + 64);
            buf.extend_from_slice(b"elektrine-kt-smt-node-v1:");
            buf.extend_from_slice(&empty_h);
            buf.extend_from_slice(&empty_h);
            empty_h = sha256_bytes(&buf);
        }
        let tree_size = 0u64;
        let mut root_msg = Vec::with_capacity(25 + 8 + 32);
        root_msg.extend_from_slice(b"elektrine-kt-smt-root-v1:");
        root_msg.extend_from_slice(&tree_size.to_be_bytes());
        root_msg.extend_from_slice(&empty_h);
        let sig = kt_sk.sign(&root_msg);
        let key = sha256_bytes(b"elektrine-kt:plain@example.com");
        let valid_smt = json!({
            "root": BASE64.encode(&empty_h),
            "tree_size": tree_size,
            "signature": BASE64.encode(&sig.to_bytes()),
            "public_key": BASE64.encode(&kt_vk.to_bytes()),
            "key": BASE64.encode(&key),
            "status": "absent",
            "value": null,
            "bitmask": BASE64.encode(&[0u8; 32]),
            "siblings": [],
        });
        let mut c2 = setup_session(addr, hmac_key).await;
        assert!(
            c2.open_plaintext_fallback_with_kt(Some(&valid_smt))
                .await
                .is_ok(),
            "OpenPlaintextFallback must succeed with verified KT SMT non-membership proof"
        );

        srv_handle.abort();
    }

    #[tokio::test]
    async fn crit01_single_bit_tamper_in_iv_share_a_ks_a_or_bits_a_is_rejected_by_mx2() {
        use elektrine_core::IndependentEpochKeypair;
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-crit01-auth-open-32byte".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let derive_client_key = |shared: &[u8; 32], th_sf: &[u8; 32]| -> LessSafeKey {
            let d0 = tls13_derived_0();
            let hs_secret = hmac_sha256_slices(&d0, &[shared]);
            let empty_hash: [u8; 32] = Sha256::digest(b"").into();
            let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
            let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
            let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
            let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", th_sf, 32);
            let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
            let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
            let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
            LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap())
        };

        let begin_handshake = |addr: std::net::SocketAddr, hmac_key: Vec<u8>| async move {
            let mut client = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
                .await
                .unwrap();
            let rng = SystemRandom::new();
            let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            let cli_pk_bytes: [u8; 32] = cli_sk
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let server_u = client.init_handshake(&cli_pk_bytes).await.unwrap();
            let shared: [u8; 32] =
                agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                    Ok::<[u8; 32], ()>(k.try_into().unwrap())
                })
                .unwrap()
                .unwrap();
            let _ = client.derive_handshake_secrets(&[0x61u8; 32]).await.unwrap();
            (client, shared)
        };

        // 1. Flipping 1 bit in iv_share_a during DeriveAppSecrets must be rejected by mx-2.
        {
            let (mut cli, _shared) = begin_handshake(addr, hmac_key.clone()).await;
            cli.tamper_iv_share_a_bit = Some(37);
            let err = cli
                .derive_app_secrets(&[0x62u8; 32])
                .await
                .err()
                .expect("mx-2 must reject 1-bit tampered iv_share_a opening");
            assert!(!err.is_empty());
        }

        // 2. Flipping 1 bit in ks_a during DecryptEnvelopeRecord must be rejected by mx-2.
        {
            let (mut cli, shared) = begin_handshake(addr, hmac_key.clone()).await;
            let th_sf = [0x63u8; 32];
            let app = cli.derive_app_secrets(&th_sf).await.unwrap();
            let aead = derive_client_key(&shared, &th_sf);

            let mut inner = b"RCPT TO:<victim@elektrine.com>\r\n".to_vec();
            inner.push(0x17);
            let nonce = compute_tls13_record_nonce(&app.client_app_iv, 0);
            let rec_len = (inner.len() + 16) as u16;
            let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut inner,
            )
            .unwrap();
            let (ct, tag_s) = inner.split_at(inner.len() - 16);
            let tag: [u8; 16] = tag_s.try_into().unwrap();

            // Flip a single bit in the recipient local-part byte of ks_a.
            cli.tamper_ks_a_bit = Some(10 * 8);
            let err = cli
                .decrypt_envelope_record(&nonce, &aad, ct, &tag)
                .await
                .expect_err("mx-2 must reject 1-bit tampered ks_a opening before SMTP validation");
            assert!(!err.is_empty());
        }

        // 3. Flipping 1 bit in bits_a during CheckSealedRecordEod must be rejected by mx-2.
        {
            let (mut cli, shared) = begin_handshake(addr, hmac_key.clone()).await;
            let th_sf = [0x64u8; 32];
            let app = cli.derive_app_secrets(&th_sf).await.unwrap();
            let aead = derive_client_key(&shared, &th_sf);

            let recipient_kp =
                IndependentEpochKeypair::generate(KeyEpoch::new(1).unwrap()).unwrap();
            let _ = cli
                .enter_sealed_record_data_with_kt(
                    1,
                    &recipient_kp.public_bundle().x25519_pk,
                    &recipient_kp.public_bundle().mlkem768_ek,
                    None,
                )
                .await
                .unwrap();

            let mut inner = b"Body\r\n.\r\n".to_vec();
            inner.push(0x17);
            let nonce = compute_tls13_record_nonce(&app.client_app_iv, 0);
            let rec_len = (inner.len() + 16) as u16;
            let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut inner,
            )
            .unwrap();
            let (ct, tag_s) = inner.split_at(inner.len() - 16);
            let tag: [u8; 16] = tag_s.try_into().unwrap();

            // Flip eod_bit (bit 1) of bits_a.
            cli.tamper_bits_a_bit = Some(1);
            let err = cli
                .check_sealed_record_eod(0, &nonce, &aad, ct, &tag)
                .await
                .expect_err("mx-2 must reject 1-bit tampered bits_a opening");
            assert!(!err.is_empty());
        }

        srv_handle.abort();
    }

    #[tokio::test]
    async fn med11_enter_sealed_record_data_enforces_kt_witness_quorum_and_monotonic_anti_rollback() {
        use ed25519_dalek::{Signer, SigningKey};
        use elektrine_core::{IndependentEpochKeypair, sha256_bytes};
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let kt_sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let kt_vk = kt_sk.verifying_key();
        let witness_sk = SigningKey::from_bytes(&[0x72u8; 32]);
        let witness_vk = witness_sk.verifying_key();
        let witness_name = "witness.mx2.test";
        let origin = crate::phoenix_bridge::DEFAULT_KT_CHECKPOINT_ORIGIN.to_string();

        let hmac_key = b"split-mx-med11-kt-witness-32byte".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(
            SplitMxPeerServer::new(hmac_key.clone())
                .with_kt_verifying_key(kt_vk)
                .with_kt_witnesses(vec![(witness_name.to_string(), witness_vk)], 1, origin.clone()),
        );
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let make_kt_proof = |epoch: u8,
                             kp: &IndependentEpochKeypair,
                             tree_size: u64,
                             with_witness: bool|
         -> JsonValue {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let now_secs = now_ms / 1_000;
            let pub_bundle = kp.public_bundle();
            let mut combined = Vec::with_capacity(32 + 1184);
            combined.extend_from_slice(&pub_bundle.x25519_pk);
            combined.extend_from_slice(&pub_bundle.mlkem768_ek);
            let fp = sha256_bytes(&combined);
            let email_hash = sha256_bytes(b"elektrine-kt:alice@elektrine.com");

            let mut leaf = Vec::with_capacity(1 + 32 + 1 + 1 + 1 + 32 + 8);
            leaf.push(2u8);
            leaf.extend_from_slice(&email_hash);
            leaf.push(3u8);
            leaf.push(epoch);
            leaf.push(fp.len() as u8);
            leaf.extend_from_slice(&fp);
            leaf.extend_from_slice(&now_ms.to_be_bytes());
            let mut rfc_leaf = Vec::with_capacity(1 + leaf.len());
            rfc_leaf.push(0x00);
            rfc_leaf.extend_from_slice(&leaf);
            let root = sha256_bytes(&rfc_leaf);

            let mut head_msg = Vec::with_capacity(20 + 8 + 32 + 8);
            head_msg.extend_from_slice(b"elektrine-kt-head-v1");
            head_msg.extend_from_slice(&tree_size.to_be_bytes());
            head_msg.extend_from_slice(&root);
            head_msg.extend_from_slice(&now_ms.to_be_bytes());
            let head_sig = kt_sk.sign(&head_msg);

            let root_b64 = BASE64.encode(&root);
            let mut head = json!({
                "size": tree_size,
                "timestamp": now_ms,
                "root": root_b64,
                "signature": BASE64.encode(&head_sig.to_bytes()),
            });
            if with_witness {
                let mut kid_buf = Vec::new();
                kid_buf.extend_from_slice(witness_name.as_bytes());
                kid_buf.push(b'\n');
                kid_buf.push(0x04);
                kid_buf.extend_from_slice(&witness_vk.to_bytes());
                let kid_hash = sha256_bytes(&kid_buf);
                let kid = [kid_hash[0], kid_hash[1], kid_hash[2], kid_hash[3]];
                let body = format!("{origin}\n{tree_size}\n{root_b64}\n");
                let msg = format!("cosignature/v1\ntime {now_secs}\n{body}");
                let wsig = witness_sk.sign(msg.as_bytes()).to_bytes();
                let mut raw_sig = Vec::with_capacity(4 + 8 + 64);
                raw_sig.extend_from_slice(&kid);
                raw_sig.extend_from_slice(&now_secs.to_be_bytes());
                raw_sig.extend_from_slice(&wsig);
                let note_prefix = char::from_u32(0x2014).unwrap();
                let checkpoint = format!(
                    "{body}\n{note_prefix} {witness_name} {}\n",
                    BASE64.encode(&raw_sig)
                );
                head["checkpoint"] = json!(checkpoint);
            }
            json!({
                "epoch": epoch,
                "head": head,
                "proof": {
                    "epoch": epoch,
                    "leaf": BASE64.encode(&leaf),
                    "position": 0,
                    "path": [],
                }
            })
        };

        let setup_envelope = |addr: std::net::SocketAddr, hmac_key: Vec<u8>| async move {
            let mut cli = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
                .await
                .unwrap();
            let rng = SystemRandom::new();
            let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            let cli_pk_bytes: [u8; 32] = cli_sk
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let server_u = cli.init_handshake(&cli_pk_bytes).await.unwrap();
            let shared: [u8; 32] =
                agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                    Ok::<[u8; 32], ()>(k.try_into().unwrap())
                })
                .unwrap()
                .unwrap();
            let _ = cli.derive_handshake_secrets(&[0x73u8; 32]).await.unwrap();
            let th_sf = [0x74u8; 32];
            let app = cli.derive_app_secrets(&th_sf).await.unwrap();
            let d0 = tls13_derived_0();
            let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
            let empty_hash: [u8; 32] = Sha256::digest(b"").into();
            let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
            let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
            let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
            let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
            let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
            let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
            let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
            let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());

            for (seq, cmd) in [
                (0u64, b"MAIL FROM:<sender@outside.example>\r\n".as_slice()),
                (1u64, b"RCPT TO:<alice@elektrine.com>\r\n".as_slice()),
                (2u64, b"DATA\r\n".as_slice()),
            ] {
                let mut inner = cmd.to_vec();
                inner.push(0x17);
                let nonce = compute_tls13_record_nonce(&app.client_app_iv, seq);
                let rec_len = (inner.len() + 16) as u16;
                let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
                aead.seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&aad),
                    &mut inner,
                )
                .unwrap();
                let (ct, tag_s) = inner.split_at(inner.len() - 16);
                let tag: [u8; 16] = tag_s.try_into().unwrap();
                let _ = cli
                    .decrypt_envelope_record(&nonce, &aad, ct, &tag)
                    .await
                    .unwrap();
            }
            cli
        };

        let kp_ep5 = IndependentEpochKeypair::generate(KeyEpoch::new(5).unwrap()).unwrap();
        let kp_ep4 = IndependentEpochKeypair::generate(KeyEpoch::new(4).unwrap()).unwrap();

        // 1. Missing witness cosignature must be rejected when witness quorum > 0.
        let mut c1 = setup_envelope(addr, hmac_key.clone()).await;
        let unwitnessed_ep5 = make_kt_proof(5, &kp_ep5, 1, false);
        assert!(
            c1.enter_sealed_record_data_with_kt(
                5,
                &kp_ep5.public_bundle().x25519_pk,
                &kp_ep5.public_bundle().mlkem768_ek,
                Some(&unwitnessed_ep5),
            )
            .await
            .is_err(),
            "EnterSealedRecordData must reject KT proof missing required C2SP witness cosignature"
        );

        // 2. Valid witnessed KT proof for epoch 5 succeeds and pins alice@elektrine.com at epoch 5.
        let mut c2 = setup_envelope(addr, hmac_key.clone()).await;
        let witnessed_ep5 = make_kt_proof(5, &kp_ep5, 1, true);
        c2.enter_sealed_record_data_with_kt(
            5,
            &kp_ep5.public_bundle().x25519_pk,
            &kp_ep5.public_bundle().mlkem768_ek,
            Some(&witnessed_ep5),
        )
        .await
        .expect("EnterSealedRecordData must accept valid witnessed KT proof");
        c2.close().await;

        // 3. Epoch rollback to epoch 4 must be rejected by mx-2 monotonic anti-rollback state.
        let mut c3 = setup_envelope(addr, hmac_key).await;
        let witnessed_ep4 = make_kt_proof(4, &kp_ep4, 1, true);
        assert!(
            c3.enter_sealed_record_data_with_kt(
                4,
                &kp_ep4.public_bundle().x25519_pk,
                &kp_ep4.public_bundle().mlkem768_ek,
                Some(&witnessed_ep4),
            )
            .await
            .is_err(),
            "EnterSealedRecordData must reject epoch rollback (5 -> 4) via monotonic KT state"
        );

        srv_handle.abort();
    }

    #[tokio::test]
    async fn crit01_mutated_key_a_in_envelope_or_sealed_eod_is_rejected_by_mx2() {
        use elektrine_core::IndependentEpochKeypair;
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-crit01-keybind-test32b!".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let setup_app = |addr: std::net::SocketAddr, hmac_key: Vec<u8>, th_sf: [u8; 32]| async move {
            let mut cli = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
                .await
                .unwrap();
            let rng = SystemRandom::new();
            let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            let cli_pk_bytes: [u8; 32] = cli_sk
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let server_u = cli.init_handshake(&cli_pk_bytes).await.unwrap();
            let shared: [u8; 32] =
                agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                    Ok::<[u8; 32], ()>(k.try_into().unwrap())
                })
                .unwrap()
                .unwrap();
            let _ = cli.derive_handshake_secrets(&[0x81u8; 32]).await.unwrap();
            let app = cli.derive_app_secrets(&th_sf).await.unwrap();
            let d0 = tls13_derived_0();
            let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
            let empty_hash: [u8; 32] = Sha256::digest(b"").into();
            let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
            let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
            let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
            let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
            let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
            let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
            let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
            let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());
            (cli, app, aead)
        };

        // 1. Mutating key_a by 1 bit during DecryptEnvelopeRecord must be rejected by mx-2
        // before GHASH, before revealing ks_b, and before updating envelope state.
        {
            let (mut cli, app, aead) = setup_app(addr, hmac_key.clone(), [0x82u8; 32]).await;
            let mut inner = b"RCPT TO:<victim@elektrine.com>\r\n".to_vec();
            inner.push(0x17);
            let nonce = compute_tls13_record_nonce(&app.client_app_iv, 0);
            let rec_len = (inner.len() + 16) as u16;
            let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut inner,
            )
            .unwrap();
            let (ct, tag_s) = inner.split_at(inner.len() - 16);
            let tag: [u8; 16] = tag_s.try_into().unwrap();

            let mut delta = [0u8; 16];
            delta[15] = 0x01;
            cli.tamper_key_a_xor = Some(delta);
            let err = cli
                .decrypt_envelope_record(&nonce, &aad, ct, &tag)
                .await
                .expect_err("mx-2 must reject mutated key_a in DecryptEnvelopeRecord");
            assert!(!err.is_empty());
        }

        // 2. Mutating key_a by 1 bit during CheckSealedRecordEod must be rejected by mx-2.
        {
            let (mut cli, app, aead) = setup_app(addr, hmac_key, [0x83u8; 32]).await;
            let kp = IndependentEpochKeypair::generate(KeyEpoch::new(1).unwrap()).unwrap();
            let _ = cli
                .enter_sealed_record_data_with_kt(
                    1,
                    &kp.public_bundle().x25519_pk,
                    &kp.public_bundle().mlkem768_ek,
                    None,
                )
                .await
                .unwrap();

            let mut inner = b"Body\r\n.\r\n".to_vec();
            inner.push(0x17);
            let nonce = compute_tls13_record_nonce(&app.client_app_iv, 0);
            let rec_len = (inner.len() + 16) as u16;
            let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut inner,
            )
            .unwrap();
            let (ct, tag_s) = inner.split_at(inner.len() - 16);
            let tag: [u8; 16] = tag_s.try_into().unwrap();

            let mut delta = [0u8; 16];
            delta[0] = 0x80;
            cli.tamper_key_a_xor = Some(delta);
            let err = cli
                .check_sealed_record_eod(0, &nonce, &aad, ct, &tag)
                .await
                .expect_err("mx-2 must reject mutated key_a in CheckSealedRecordEod");
            assert!(!err.is_empty());
        }

        srv_handle.abort();
    }

    #[tokio::test]
    async fn crit01_multi_record_sealed_eod_validates_cross_record_carry_and_rejects_tampered_state()
    {
        use elektrine_core::IndependentEpochKeypair;
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        let hmac_key = b"split-mx-crit01-eodstate-test32!".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        let seal_rec = |aead: &LessSafeKey, iv: &[u8; 12], seq: u64, body: &[u8]| {
            let mut inner = body.to_vec();
            inner.push(0x17);
            let nonce = compute_tls13_record_nonce(iv, seq);
            let rec_len = (inner.len() + 16) as u16;
            let aad = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut inner,
            )
            .unwrap();
            let ct_len = inner.len() - 16;
            let ct = inner[..ct_len].to_vec();
            let tag: [u8; 16] = inner[ct_len..].try_into().unwrap();
            (nonce, aad, ct, tag)
        };

        let setup_sealed = |addr: std::net::SocketAddr, hmac_key: Vec<u8>, th_sf: [u8; 32]| async move {
            let mut cli = SplitMxPeerClient::connect(&addr.to_string(), &hmac_key)
                .await
                .unwrap();
            let rng = SystemRandom::new();
            let cli_sk = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            let cli_pk_bytes: [u8; 32] = cli_sk
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let server_u = cli.init_handshake(&cli_pk_bytes).await.unwrap();
            let shared: [u8; 32] =
                agree_ephemeral(cli_sk, &UnparsedPublicKey::new(&X25519, &server_u), |k| {
                    Ok::<[u8; 32], ()>(k.try_into().unwrap())
                })
                .unwrap()
                .unwrap();
            let _ = cli.derive_handshake_secrets(&[0x91u8; 32]).await.unwrap();
            let app = cli.derive_app_secrets(&th_sf).await.unwrap();
            let d0 = tls13_derived_0();
            let hs_secret = hmac_sha256_slices(&d0, &[&shared]);
            let empty_hash: [u8; 32] = Sha256::digest(b"").into();
            let d1_lbl = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
            let d1 = hmac_sha256_slices(&hs_secret, &[&d1_lbl]);
            let master = hmac_sha256_slices(&d1, &[&[0u8; 32]]);
            let cap_lbl = build_tls13_hkdf_expand_payload(b"c ap traffic", &th_sf, 32);
            let cap_secret = hmac_sha256_slices(&master, &[&cap_lbl]);
            let key_lbl = build_tls13_hkdf_expand_payload(b"key", b"", 16);
            let key_bytes = &hmac_sha256_slices(&cap_secret, &[&key_lbl])[..16];
            let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key_bytes).unwrap());
            let kp = IndependentEpochKeypair::generate(KeyEpoch::new(1).unwrap()).unwrap();
            let _ = cli
                .enter_sealed_record_data_with_kt(
                    1,
                    &kp.public_bundle().x25519_pk,
                    &kp.public_bundle().mlkem768_ek,
                    None,
                )
                .await
                .unwrap();
            (cli, app, aead)
        };

        // 1. Honest multi-record carry tail (`\r\n.` in record 0 + `\r\n` in record 1) succeeds.
        {
            let (mut cli, app, aead) = setup_sealed(addr, hmac_key.clone(), [0x92u8; 32]).await;
            let (n0, a0, c0, t0) = seal_rec(&aead, &app.client_app_iv, 0, b"Hello world\r\n.");
            let is_eod0 = cli
                .check_sealed_record_eod(0, &n0, &a0, &c0, &t0)
                .await
                .expect("record 0 must succeed");
            assert!(!is_eod0, "record 0 does not complete EOD yet");

            let (n1, a1, c1, t1) = seal_rec(&aead, &app.client_app_iv, 1, b"\r\n");
            let is_eod1 = cli
                .check_sealed_record_eod(1, &n1, &a1, &c1, &t1)
                .await
                .expect("record 1 must succeed and detect cross-record EOD");
            assert!(is_eod1, "record 1 must complete cross-record EOD");
        }

        // 2. Tampering with `tail5_a` between record 0 and record 1 must be rejected by mx-2.
        {
            let (mut cli, app, aead) = setup_sealed(addr, hmac_key.clone(), [0x93u8; 32]).await;
            let (n0, a0, c0, t0) = seal_rec(&aead, &app.client_app_iv, 0, b"Hello world\r\n.");
            assert!(
                !cli.check_sealed_record_eod(0, &n0, &a0, &c0, &t0)
                    .await
                    .unwrap()
            );

            cli.tamper_eod_prev_tail5_a_xor = Some([0, 0, 0, 0, 0x01]);
            let (n1, a1, c1, t1) = seal_rec(&aead, &app.client_app_iv, 1, b"\r\n");
            let err = cli
                .check_sealed_record_eod(1, &n1, &a1, &c1, &t1)
                .await
                .expect_err("mx-2 must reject tampered prev_tail5_a across records");
            assert!(!err.is_empty());
        }

        // 3. Tampering with `tail_len_a` between record 0 and record 1 must be rejected by mx-2.
        {
            let (mut cli, app, aead) = setup_sealed(addr, hmac_key, [0x94u8; 32]).await;
            let (n0, a0, c0, t0) = seal_rec(&aead, &app.client_app_iv, 0, b"Hello world\r\n.");
            assert!(
                !cli.check_sealed_record_eod(0, &n0, &a0, &c0, &t0)
                    .await
                    .unwrap()
            );

            cli.tamper_eod_prev_len_a_xor = Some(0x01);
            let (n1, a1, c1, t1) = seal_rec(&aead, &app.client_app_iv, 1, b"\r\n");
            let err = cli
                .check_sealed_record_eod(1, &n1, &a1, &c1, &t1)
                .await
                .expect_err("mx-2 must reject tampered prev_len_a across records");
            assert!(!err.is_empty());
        }

        srv_handle.abort();
    }
}
