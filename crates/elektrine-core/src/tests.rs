use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::{BASE64, HEXLOWER};
use hmac::Mac;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};

use super::*;

#[test]
fn dual_mode_sovereign_upgrade_preserves_mvk() {
    let account_uuid = [0x42u8; 16];
    let server_ram_kms_key = [0x99u8; 32];
    let client_password = b"correct-horse-battery-staple-2026";
    let webauthn_prf = [0x77u8; 32];
    let recovery_seed =
        "abandon ability able about above absent absorb abstract absurd abuse access accident";

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch1 = KeyEpoch::INITIAL;

    let hist_header = seal_header_blob_mvk(
        &mvk,
        VaultDomain::Mail,
        epoch1,
        b"subject: day-one",
        b"aad-1",
    )
    .unwrap();
    let hist_body = seal_body_blob_mvk(
        &mvk,
        VaultDomain::Engram,
        epoch1,
        b"# Sovereign Note",
        b"aad-2",
    )
    .unwrap();

    let mut bundle = mvk
        .wrap_for_standard_kms(&account_uuid, client_password, &server_ram_kms_key)
        .unwrap();
    assert_eq!(bundle.encryption_mode, CustodyMode::StandardKms);
    assert!(bundle.wrapped_mvk_kms.is_some());

    let kms_unwrapped = MasterVaultKey::unwrap_from_standard_kms(
        &account_uuid,
        bundle.wrapped_mvk_kms.as_deref().unwrap(),
        &server_ram_kms_key,
    )
    .unwrap();
    assert_eq!(
        kms_unwrapped.to_zeroizing_bytes().as_slice(),
        mvk.to_zeroizing_bytes().as_slice()
    );

    let sql_transition = MasterVaultKey::upgrade_to_sovereign_zero_knowledge(
        &account_uuid,
        &mut bundle,
        client_password,
        &webauthn_prf,
        recovery_seed,
    )
    .unwrap();

    assert_eq!(sql_transition.encryption_mode, 1);
    assert!(sql_transition.wrapped_mvk_kms.is_none());
    assert!(bundle.wrapped_mvk_kms.is_none());

    let prf_mvk = MasterVaultKey::unwrap_from_sovereign_prf(
        &account_uuid,
        &bundle.wrapped_mvk_client,
        &webauthn_prf,
    )
    .unwrap();
    let recovered_mvk = MasterVaultKey::unwrap_from_recovery_seed(
        &account_uuid,
        bundle.wrapped_mvk_recovery.as_deref().unwrap(),
        recovery_seed,
    )
    .unwrap();

    assert_eq!(
        &*unseal_header_blob_mvk(&prf_mvk, VaultDomain::Mail, &hist_header, b"aad-1").unwrap(),
        b"subject: day-one"
    );
    assert_eq!(
        &*unseal_body_blob_mvk(&recovered_mvk, VaultDomain::Engram, &hist_body, b"aad-2").unwrap(),
        b"# Sovereign Note"
    );
}

#[test]
fn hybrid_x25519_mlkem768_uniform_blobs_and_epoch_rotation() {
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch1 = KeyEpoch::new(0x01).unwrap();
    let epoch2 = epoch1.next().unwrap();

    let (pk1, sk1) = mvk.derive_epoch_kem_keypair(epoch1).unwrap();
    let (pk2, sk2) = mvk.derive_epoch_kem_keypair(epoch2).unwrap();

    let leaf_vk1 = mvk.derive_epoch_leaf_verifying_key(epoch1).unwrap();
    pk1.verify_merkle_leaf(&leaf_vk1).unwrap();

    let hdr1 = seal_header_blob_hybrid(&pk1, b"epoch-1-mail-header", b"hdr-aad").unwrap();
    let body2 = seal_body_blob_hybrid(&pk2, b"epoch-2-mail-body", b"body-aad").unwrap();
    let chat2 = seal_chat_frame_hybrid(&pk2, b"4kb-sealed-sender-frame", b"chat-aad").unwrap();

    assert_eq!(hdr1.as_bytes().len(), HEADER_BLOB_LEN);
    assert_eq!(body2.as_bytes().len(), BODY_BLOB_LEN);
    assert_eq!(chat2.as_bytes().len(), CHAT_FRAME_LEN);
    assert_eq!(hdr1.key_epoch().unwrap(), epoch1);
    assert_eq!(body2.key_epoch().unwrap(), epoch2);

    assert_eq!(
        unseal_header_blob_hybrid(&sk2, &hdr1, b"hdr-aad").unwrap_err(),
        CoreError::EpochMismatch {
            expected: 2,
            actual: 1
        }
    );

    assert_eq!(
        &*unseal_header_blob_hybrid(&sk1, &hdr1, b"hdr-aad").unwrap(),
        b"epoch-1-mail-header"
    );
    assert_eq!(
        &*unseal_body_blob_hybrid(&sk2, &body2, b"body-aad").unwrap(),
        b"epoch-2-mail-body"
    );
    assert_eq!(
        &*unseal_chat_frame_hybrid(&sk2, &chat2, b"chat-aad").unwrap(),
        b"4kb-sealed-sender-frame"
    );
}

#[test]
fn streaming_1mb_cas_chunk_roundtrip_and_reorder_rejection() {
    let seed = [0x5Au8; 32];
    let account_uuid = [0x11u8; 16];
    let chunk_id = [0x22u8; 16];
    let mut scratch = vec![0u8; CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD];
    let mut cas = CasChunk::zeroed();

    seal_cas_chunk_into(
        KeyEpoch::INITIAL,
        &seed,
        &account_uuid,
        &chunk_id,
        0,
        b"streaming-attachment-window-0",
        &mut scratch,
        &mut cas,
    )
    .unwrap();
    assert_eq!(cas.as_bytes().len(), CAS_CHUNK_LEN);

    assert!(unseal_cas_chunk(&seed, &account_uuid, &chunk_id, 1, &cas).is_err());

    let opened = unseal_cas_chunk(&seed, &account_uuid, &chunk_id, 0, &cas).unwrap();
    assert_eq!(&*opened, b"streaming-attachment-window-0");
}

#[test]
fn canonical_email_and_clean_handle_validation() {
    let parsed = normalize_canonical_email("  Alice+Shopping.2026@Elektrine.COM ").unwrap();
    assert_eq!(parsed.delivered_to, "alice+shopping.2026@elektrine.com");
    assert_eq!(parsed.routing_address, "alice@elektrine.com");
    assert_eq!(parsed.catchall_wildcard, "*@elektrine.com");
    assert_eq!(parsed.subaddress_tag.as_deref(), Some("shopping.2026"));

    assert_eq!(validate_public_handle("alice").unwrap(), "alice");
    assert!(validate_public_handle("@alice").is_err());
    assert_eq!(
        validate_public_handle("engram").unwrap_err(),
        CoreError::ReservedRouteCollision
    );
    assert_eq!(
        validate_public_handle(".well-known").unwrap_err(),
        CoreError::ReservedRouteCollision
    );
}

#[test]
fn stateless_aes_siv_burner_alias_and_revocation_bitmap() {
    let master_key = [0x3Cu8; 64];
    let account_uuid = [0xABu8; 16];
    let alias =
        encode_stateless_burner_alias(&master_key, &account_uuid, 42, "alias-one.example").unwrap();
    assert!(alias.ends_with("@alias-one.example"));

    let local = alias.split('@').next().unwrap();
    let forged = format!("{local}@alias-two.example");
    assert_eq!(
        decode_stateless_burner_alias(&master_key, &forged, None).unwrap_err(),
        CoreError::BurnerAliasInvalidToken
    );

    let mut bitmap = AliasRevokedBitmap::default();
    let decoded = decode_stateless_burner_alias(&master_key, &alias, Some(&bitmap)).unwrap();
    assert_eq!(decoded.account_uuid, account_uuid);
    assert_eq!(decoded.alias_index, 42);

    bitmap.revoke(42).unwrap();
    assert_eq!(
        decode_stateless_burner_alias(&master_key, &alias, Some(&bitmap)).unwrap_err(),
        CoreError::BurnerAliasRevoked { alias_index: 42 }
    );
}

#[test]
fn privacy_pass_blind_rsa_voucher_and_blake3_franking() {
    let mut rng = CoreRng;
    let issuer_sk = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let issuer_pk = RsaPublicKey::from(&issuer_sk);

    let challenge = PrivacyPassChallenge::generate(20261112, VoucherPurpose::MaidVpnExit).unwrap();
    let (blind_req, blind_state) = blind_privacy_pass_voucher(&issuer_pk, &challenge).unwrap();
    let blind_resp = blind_sign_privacy_pass_voucher(&issuer_sk, &blind_req).unwrap();
    let unblinded =
        unblind_privacy_pass_voucher(&issuer_pk, &challenge, blind_state, &blind_resp).unwrap();

    assert_ne!(blind_req.blinded_msg, unblinded.signature);

    let nullifier = verify_privacy_pass_voucher(
        &issuer_pk,
        &unblinded,
        20261112,
        VoucherPurpose::MaidVpnExit,
    )
    .unwrap();
    assert_eq!(nullifier, unblinded.replay_nullifier_sha256());

    assert!(
        verify_privacy_pass_voucher(
            &issuer_pk,
            &unblinded,
            20261113,
            VoucherPurpose::MaidVpnExit
        )
        .is_err()
    );

    let server_key = [0x7Fu8; 32];
    let origin_hash = *blake3::hash(b"spammer@example.org").as_bytes();
    let stamp = compute_franking_stamp(&server_key, &origin_hash, b"phishing body");
    assert!(verify_franking_stamp(
        &server_key,
        &origin_hash,
        b"phishing body",
        &stamp
    ));
    assert!(!verify_franking_stamp(
        &server_key,
        &origin_hash,
        b"forged innocent body",
        &stamp
    ));
}

#[test]
fn local_sqlite_fts5_omnibar_query_builder() {
    let q = build_local_fts5_omnibar_query("app:engram quantum lattice", LocalSearchScope::All, 25)
        .unwrap();
    assert_eq!(q.scope_param, Some("engram"));
    assert_eq!(q.fts_match_expr, "\"quantum\"* AND \"lattice\"*");
    assert!(q.sql.contains("bm25(vault_fts"));
}

#[test]
fn exact_capacity_limit_payloads_roundtrip() {
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::INITIAL;
    let (pk, sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();

    let header_payload = vec![0x41u8; HYBRID_HEADER_MAX_PAYLOAD_LEN];
    let header_blob = seal_header_blob_hybrid(&pk, &header_payload, b"hdr-aad").unwrap();
    assert_eq!(header_blob.as_bytes().len(), HEADER_BLOB_LEN);
    let unsealed_hdr = unseal_header_blob_hybrid(&sk, &header_blob, b"hdr-aad").unwrap();
    assert_eq!(&*unsealed_hdr, &header_payload);

    let body_payload = vec![0x42u8; HYBRID_BODY_MAX_PAYLOAD_LEN];
    let body_blob = seal_body_blob_hybrid(&pk, &body_payload, b"body-aad").unwrap();
    assert_eq!(body_blob.as_bytes().len(), BODY_BLOB_LEN);
    let unsealed_body = unseal_body_blob_hybrid(&sk, &body_blob, b"body-aad").unwrap();
    assert_eq!(&*unsealed_body, &body_payload);

    let chat_payload = vec![0x43u8; HYBRID_CHAT_MAX_PAYLOAD_LEN];
    let chat_frame = seal_chat_frame_hybrid(&pk, &chat_payload, b"chat-aad").unwrap();
    assert_eq!(chat_frame.as_bytes().len(), CHAT_FRAME_LEN);
    let unsealed_chat = unseal_chat_frame_hybrid(&sk, &chat_frame, b"chat-aad").unwrap();
    assert_eq!(&*unsealed_chat, &chat_payload);

    let seed = [0x55u8; 32];
    let account_uuid = [0xAAu8; 16];
    let chunk_id = [0xBBu8; 16];
    let cas_payload = vec![0x44u8; CAS_CHUNK_MAX_PAYLOAD_LEN];
    let mut scratch = vec![0u8; CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD];
    let mut cas = CasChunk::zeroed();
    seal_cas_chunk_into(
        epoch,
        &seed,
        &account_uuid,
        &chunk_id,
        0,
        &cas_payload,
        &mut scratch,
        &mut cas,
    )
    .unwrap();
    assert_eq!(cas.as_bytes().len(), CAS_CHUNK_LEN);
    let unsealed_cas = unseal_cas_chunk(&seed, &account_uuid, &chunk_id, 0, &cas).unwrap();
    assert_eq!(&*unsealed_cas, &cas_payload);
}

#[test]
fn payload_overflow_rejection() {
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::INITIAL;
    let (pk, _sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();

    let overflow_hdr = vec![0xAAu8; HYBRID_HEADER_MAX_PAYLOAD_LEN + 1];
    match seal_header_blob_hybrid(&pk, &overflow_hdr, b"hdr-aad") {
        Err(err) => assert_eq!(
            err,
            CoreError::PayloadTooLarge {
                len: HYBRID_HEADER_MAX_PAYLOAD_LEN + 1,
                max: HYBRID_HEADER_MAX_PAYLOAD_LEN,
            }
        ),
        Ok(_) => panic!("seal_header_blob_hybrid must reject overflow payload"),
    }

    let overflow_body = vec![0xBBu8; HYBRID_BODY_MAX_PAYLOAD_LEN + 1];
    match seal_body_blob_hybrid(&pk, &overflow_body, b"body-aad") {
        Err(err) => assert_eq!(
            err,
            CoreError::PayloadTooLarge {
                len: HYBRID_BODY_MAX_PAYLOAD_LEN + 1,
                max: HYBRID_BODY_MAX_PAYLOAD_LEN,
            }
        ),
        Ok(_) => panic!("seal_body_blob_hybrid must reject overflow payload"),
    }

    let overflow_chat = vec![0xCCu8; HYBRID_CHAT_MAX_PAYLOAD_LEN + 1];
    match seal_chat_frame_hybrid(&pk, &overflow_chat, b"chat-aad") {
        Err(err) => assert_eq!(
            err,
            CoreError::PayloadTooLarge {
                len: HYBRID_CHAT_MAX_PAYLOAD_LEN + 1,
                max: HYBRID_CHAT_MAX_PAYLOAD_LEN,
            }
        ),
        Ok(_) => panic!("seal_chat_frame_hybrid must reject overflow payload"),
    }

    let seed = [0x55u8; 32];
    let account_uuid = [0xAAu8; 16];
    let chunk_id = [0xBBu8; 16];
    let overflow_cas = vec![0xDDu8; CAS_CHUNK_MAX_PAYLOAD_LEN + 1];
    let mut scratch = vec![0u8; CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD];
    let mut cas = CasChunk::zeroed();
    match seal_cas_chunk_into(
        epoch,
        &seed,
        &account_uuid,
        &chunk_id,
        0,
        &overflow_cas,
        &mut scratch,
        &mut cas,
    ) {
        Err(err) => assert_eq!(
            err,
            CoreError::PayloadTooLarge {
                len: CAS_CHUNK_MAX_PAYLOAD_LEN + 1,
                max: CAS_CHUNK_MAX_PAYLOAD_LEN,
            }
        ),
        Ok(_) => panic!("seal_cas_chunk_into must reject overflow payload"),
    }
}

#[test]
fn corrupted_padding_and_ciphertext_rejection() {
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::INITIAL;
    let (pk, sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();

    let hdr_blob = seal_header_blob_hybrid(&pk, b"small header payload", b"hdr-aad").unwrap();
    let mut corrupted_hdr_bytes = *hdr_blob.as_bytes();
    corrupted_hdr_bytes[HEADER_BLOB_LEN - 10] ^= 0xA5;
    let corrupted_hdr = HeaderBlob::from_array(corrupted_hdr_bytes);
    let res_hdr = unseal_header_blob_hybrid(&sk, &corrupted_hdr, b"hdr-aad");
    assert!(matches!(
        res_hdr,
        Err(CoreError::AeadOpenFailed) | Err(CoreError::MalformedEnvelope)
    ));

    let body_blob = seal_body_blob_hybrid(&pk, b"small body payload", b"body-aad").unwrap();
    let mut corrupted_body_bytes = Box::new(*body_blob.as_bytes());
    corrupted_body_bytes[BODY_BLOB_LEN - 50] ^= 0x5A;
    let corrupted_body = BodyBlob::from_boxed(corrupted_body_bytes);
    let res_body = unseal_body_blob_hybrid(&sk, &corrupted_body, b"body-aad");
    assert!(matches!(
        res_body,
        Err(CoreError::AeadOpenFailed) | Err(CoreError::MalformedEnvelope)
    ));

    let chat_frame = seal_chat_frame_hybrid(&pk, b"small chat payload", b"chat-aad").unwrap();
    let mut corrupted_chat_bytes = *chat_frame.as_bytes();
    corrupted_chat_bytes[CHAT_FRAME_LEN - 20] ^= 0x3C;
    let corrupted_chat = ChatFrame::from_array(corrupted_chat_bytes);
    let res_chat = unseal_chat_frame_hybrid(&sk, &corrupted_chat, b"chat-aad");
    assert!(matches!(
        res_chat,
        Err(CoreError::AeadOpenFailed) | Err(CoreError::MalformedEnvelope)
    ));

    match HeaderBlob::from_slice(&[0u8; 100]) {
        Err(e) => assert_eq!(e, CoreError::MalformedEnvelope),
        Ok(_) => panic!("HeaderBlob must reject truncated slice"),
    }
    match BodyBlob::from_slice(&[0u8; 100]) {
        Err(e) => assert_eq!(e, CoreError::MalformedEnvelope),
        Ok(_) => panic!("BodyBlob must reject truncated slice"),
    }
    match ChatFrame::from_slice(&[0u8; 100]) {
        Err(e) => assert_eq!(e, CoreError::MalformedEnvelope),
        Ok(_) => panic!("ChatFrame must reject truncated slice"),
    }
}

#[test]
fn empty_payload_handling_roundtrip() {
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::INITIAL;
    let (pk, sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();

    let empty_hdr = seal_header_blob_hybrid(&pk, b"", b"hdr-aad").unwrap();
    assert_eq!(empty_hdr.as_bytes().len(), HEADER_BLOB_LEN);
    let opened_hdr = unseal_header_blob_hybrid(&sk, &empty_hdr, b"hdr-aad").unwrap();
    assert_eq!(&*opened_hdr, b"");

    let empty_body = seal_body_blob_hybrid(&pk, b"", b"body-aad").unwrap();
    assert_eq!(empty_body.as_bytes().len(), BODY_BLOB_LEN);
    let opened_body = unseal_body_blob_hybrid(&sk, &empty_body, b"body-aad").unwrap();
    assert_eq!(&*opened_body, b"");

    let empty_chat = seal_chat_frame_hybrid(&pk, b"", b"chat-aad").unwrap();
    assert_eq!(empty_chat.as_bytes().len(), CHAT_FRAME_LEN);
    let opened_chat = unseal_chat_frame_hybrid(&sk, &empty_chat, b"chat-aad").unwrap();
    assert_eq!(&*opened_chat, b"");

    let seed = [0x55u8; 32];
    let account_uuid = [0xAAu8; 16];
    let chunk_id = [0xBBu8; 16];
    let mut scratch = vec![0u8; CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD];
    let mut cas = CasChunk::zeroed();
    seal_cas_chunk_into(
        epoch,
        &seed,
        &account_uuid,
        &chunk_id,
        0,
        b"",
        &mut scratch,
        &mut cas,
    )
    .unwrap();
    assert_eq!(cas.as_bytes().len(), CAS_CHUNK_LEN);
    let opened_cas = unseal_cas_chunk(&seed, &account_uuid, &chunk_id, 0, &cas).unwrap();
    assert_eq!(&*opened_cas, b"");
}

#[test]
fn burner_alias_index_boundaries_and_fail_closed() {
    let master_key = [0x3Cu8; 64];
    let account_uuid = [0xABu8; 16];

    let alias0 =
        encode_stateless_burner_alias(&master_key, &account_uuid, 0, "elektrine.com").unwrap();
    let decoded0 = decode_stateless_burner_alias(&master_key, &alias0, None).unwrap();
    assert_eq!(decoded0.account_uuid, account_uuid);
    assert_eq!(decoded0.alias_index, 0);

    let alias255 =
        encode_stateless_burner_alias(&master_key, &account_uuid, 255, "elektrine.com").unwrap();
    let decoded255 = decode_stateless_burner_alias(&master_key, &alias255, None).unwrap();
    assert_eq!(decoded255.account_uuid, account_uuid);
    assert_eq!(decoded255.alias_index, 255);

    let mut bitmap = AliasRevokedBitmap::default();
    assert!(!bitmap.is_revoked(0));
    assert!(!bitmap.is_revoked(255));
    bitmap.revoke(0).unwrap();
    bitmap.revoke(255).unwrap();
    assert!(bitmap.is_revoked(0));
    assert!(bitmap.is_revoked(255));
    assert_eq!(
        decode_stateless_burner_alias(&master_key, &alias0, Some(&bitmap)).unwrap_err(),
        CoreError::BurnerAliasRevoked { alias_index: 0 }
    );
    assert_eq!(
        decode_stateless_burner_alias(&master_key, &alias255, Some(&bitmap)).unwrap_err(),
        CoreError::BurnerAliasRevoked { alias_index: 255 }
    );

    assert_eq!(
        encode_stateless_burner_alias(&master_key, &account_uuid, 256, "elektrine.com")
            .unwrap_err(),
        CoreError::BurnerAliasEncodingFailed
    );
    assert_eq!(
        encode_stateless_burner_alias(&master_key, &account_uuid, 512, "elektrine.com")
            .unwrap_err(),
        CoreError::BurnerAliasEncodingFailed
    );
    assert!(bitmap.is_revoked(256));
    assert!(bitmap.is_revoked(1000));
    assert_eq!(
        bitmap.revoke(256).unwrap_err(),
        CoreError::BurnerAliasRevoked { alias_index: 256 }
    );
}

#[test]
fn privacy_pass_purpose_mismatch_rejection() {
    let mut rng = CoreRng;
    let issuer_sk = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let issuer_pk = RsaPublicKey::from(&issuer_sk);

    let challenge = PrivacyPassChallenge::generate(20261112, VoucherPurpose::MaidVpnExit).unwrap();
    let (blind_req, blind_state) = blind_privacy_pass_voucher(&issuer_pk, &challenge).unwrap();
    let blind_resp = blind_sign_privacy_pass_voucher(&issuer_sk, &blind_req).unwrap();
    let unblinded =
        unblind_privacy_pass_voucher(&issuer_pk, &challenge, blind_state, &blind_resp).unwrap();

    let valid_res = verify_privacy_pass_voucher(
        &issuer_pk,
        &unblinded,
        20261112,
        VoucherPurpose::MaidVpnExit,
    );
    assert!(valid_res.is_ok());

    let mismatch_res = verify_privacy_pass_voucher(
        &issuer_pk,
        &unblinded,
        20261112,
        VoucherPurpose::OutboundSmtpQuota,
    );
    assert_eq!(mismatch_res.unwrap_err(), CoreError::VoucherPurposeMismatch);
}

#[test]
fn key_epoch_zero_rejection() {
    assert_eq!(KeyEpoch::new(0), Err(CoreError::InvalidKeyEpoch));
    assert_eq!(KeyEpoch::new(0).ok(), None);

    let epoch1 = KeyEpoch::new(1).unwrap();
    assert_eq!(epoch1.as_u8(), 1);
    let epoch255 = KeyEpoch::new(255).unwrap();
    assert_eq!(epoch255.as_u8(), 255);

    assert_eq!(epoch255.next(), Err(CoreError::InvalidKeyEpoch));
}

#[test]
fn padme_length_matches_elixir_vault_envelope() {
    assert_eq!(padme_length(0, 512), 512);
    assert_eq!(padme_length(512, 512), 512);
    assert_eq!(padme_length(513, 512), 544);
    assert_eq!(padme_length(1_500, 2_048), 2_048);
    assert_eq!(padme_length(2_049, 2_048), 2_176);
    assert_eq!(padme_length(65_536, 65_536), 65_536);
    assert_eq!(padme_length(70_000, 65_536), 71_680);
}

#[test]
fn mailbox_hybrid_v4_seal_unseal_with_padme_growth() {
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pk, sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();

    let preview_bytes = b"{\"from\":\"alice@example.com\",\"snippet\":\"hi\"}";
    let sealed_preview = seal_mailbox_hybrid_v4(
        epoch,
        &pk.x25519_pk,
        &pk.mlkem768_ek,
        preview_bytes,
        "preview",
        HEADER_BLOB_LEN,
    )
    .unwrap();
    assert_eq!(sealed_preview.blob.len(), HEADER_BLOB_LEN);
    let unsealed_preview = unseal_mailbox_hybrid_v4(&sk, &sealed_preview.blob, "preview").unwrap();
    assert_eq!(unsealed_preview.as_slice(), preview_bytes);

    assert!(unseal_mailbox_hybrid_v4(&sk, &sealed_preview.blob, "message").is_err());

    let large_msg = vec![0x61u8; 95_000];
    let sealed_msg = seal_mailbox_hybrid_v4(
        epoch,
        &pk.x25519_pk,
        &pk.mlkem768_ek,
        &large_msg,
        "message",
        BODY_BLOB_LEN,
    )
    .unwrap();
    let expected_total = padme_length(1166 + large_msg.len(), BODY_BLOB_LEN);
    assert_eq!(sealed_msg.blob.len(), expected_total);
    assert!(sealed_msg.blob.len() > BODY_BLOB_LEN);
    let unsealed_msg = unseal_mailbox_hybrid_v4(&sk, &sealed_msg.blob, "message").unwrap();
    assert_eq!(unsealed_msg.as_slice(), large_msg.as_slice());
}

#[test]
fn rsa_oaep_v2_roundtrip_and_tamper_rejection() {
    use rsa::pkcs8::EncodePublicKey;

    let mut rng = CoreRng;
    let sk = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pk = RsaPublicKey::from(&sk);
    let spki_der = pk.to_public_key_der().unwrap();
    let spki_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        BASE64.encode(spki_der.as_bytes())
    );

    let parsed_pk = parse_rsa_public_key_pem(&spki_pem).unwrap();
    assert_eq!(parsed_pk, pk);

    let fixed_seed = [0x37u8; 32];
    let msg = b"32-byte-aes-256-gcm-content-key!";
    let ct1 = rsa_oaep_sha256_encrypt_with_seed(&parsed_pk, msg, b"", &fixed_seed).unwrap();
    let ct2 = rsa_oaep_sha256_encrypt_with_seed(&parsed_pk, msg, b"", &fixed_seed).unwrap();
    assert_eq!(ct1, ct2);
    assert_eq!(ct1.len(), 256);
    let pt = rsa_oaep_sha256_decrypt(&sk, &ct1, b"").unwrap();
    assert_eq!(pt.as_slice(), msg);
    assert!(rsa_oaep_sha256_decrypt(&sk, &ct1, b"wrong-label").is_err());

    let aad = br#"{"content_algorithm":"AES-256-GCM","key_algorithm":"RSA-OAEP-SHA256","kind":"message","purpose":"elektrine-private-mailbox","version":2}"#;
    let padded_json = vec![b' '; 512];
    let v2 = seal_mailbox_rsa_v2(&parsed_pk, &padded_json, aad).unwrap();
    let opened =
        unseal_mailbox_rsa_v2(&sk, &v2.encrypted_key, &v2.iv, &v2.ciphertext, &v2.tag, aad)
            .unwrap();
    assert_eq!(opened.as_slice(), padded_json.as_slice());

    assert!(
        unseal_mailbox_rsa_v2(
            &sk,
            &v2.encrypted_key,
            &v2.iv,
            &v2.ciphertext,
            &v2.tag,
            b"{}"
        )
        .is_err()
    );
}

#[test]
fn outbound_ephemeral_seal_key_multi_recipient_roundtrip() {
    let primary = OutboundEphemeralSealKey::generate().unwrap();
    let backup = OutboundEphemeralSealKey::generate().unwrap();
    assert!(primary.key_id().starts_with("mta_eph_"));
    assert_eq!(primary.key_id().len(), 8 + 16);
    assert_ne!(primary.key_id(), backup.key_id());

    let inner_json =
        br#"{"from":"alice@elektrine.com","to":["bob@example.org"],"subject":"Secret"}"#;
    let sealed = seal_outbound_payload_for_recipients(
        &[
            (primary.key_id(), *primary.public_key_bytes()),
            (backup.key_id(), *backup.public_key_bytes()),
        ],
        inner_json,
    )
    .unwrap();
    assert_eq!(sealed.recipients.len(), 2);

    let p_open = primary
        .unseal_payload(
            &sealed.recipients[0],
            &sealed.payload_nonce,
            &sealed.ciphertext,
            &sealed.tag,
        )
        .unwrap();
    let b_open = backup
        .unseal_payload(
            &sealed.recipients[1],
            &sealed.payload_nonce,
            &sealed.ciphertext,
            &sealed.tag,
        )
        .unwrap();
    assert_eq!(p_open.as_slice(), inner_json);
    assert_eq!(b_open.as_slice(), inner_json);

    assert!(
        primary
            .unseal_payload(
                &sealed.recipients[1],
                &sealed.payload_nonce,
                &sealed.ciphertext,
                &sealed.tag,
            )
            .is_err()
    );
}

#[test]
fn raw_hybrid_secret_seed_and_expanded_roundtrip() {
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pk, sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();

    let expanded_dk = sk.export_mlkem768_dk_bytes().unwrap();
    assert_eq!(expanded_dk.len(), MLKEM768_DK_LEN);

    let sealed = seal_mailbox_hybrid_v4(
        epoch,
        &pk.x25519_pk,
        &pk.mlkem768_ek,
        b"{\"subject\":\"Raw Key Mailbox Unseal\"}",
        "message",
        BODY_BLOB_LEN,
    )
    .unwrap();

    let opened_dk = unseal_mailbox_hybrid_v4_with_raw_keys(
        &sk.x25519_sk,
        &expanded_dk,
        &sealed.blob,
        "message",
    )
    .unwrap();
    assert_eq!(
        opened_dk.as_slice(),
        b"{\"subject\":\"Raw Key Mailbox Unseal\"}"
    );

    let opened_seed = unseal_mailbox_hybrid_v4_with_raw_keys(
        &sk.x25519_sk,
        &sk.mlkem768_seed,
        &sealed.blob,
        "message",
    )
    .unwrap();
    assert_eq!(opened_seed.as_slice(), opened_dk.as_slice());

    assert_eq!(
        HybridSecretKeyBundle::from_raw_keys(epoch, &[0u8; 31], &expanded_dk).unwrap_err(),
        CoreError::InvalidPublicKeyBundle
    );
    assert_eq!(
        HybridSecretKeyBundle::from_raw_keys(epoch, &[0u8; 32], &[0u8; 100]).unwrap_err(),
        CoreError::InvalidPublicKeyBundle
    );
    let mut wrong_x = sk.x25519_sk;
    wrong_x[0] ^= 0xff;
    assert_eq!(
        unseal_mailbox_hybrid_v4_with_raw_keys(&wrong_x, &expanded_dk, &sealed.blob, "message")
            .unwrap_err(),
        CoreError::AeadOpenFailed
    );
}

#[test]
fn xchacha20_poly1305_roundtrip_and_tamper_rejection() {
    let key = [0x42u8; 32];
    let pt = b"SQLite format 3\0zero-knowledge-opfs-snapshot";
    let aad = b"elektrine-opfs-aad";
    let ct = xchacha20_poly1305_seal(&key, pt, aad).unwrap();
    assert!(!ct.windows(15).any(|w| w == b"SQLite format 3"));

    let opened = xchacha20_poly1305_open(&key, &ct, aad).unwrap();
    assert_eq!(opened.as_slice(), pt);

    assert_eq!(
        xchacha20_poly1305_open(&key, &ct, b"wrong-aad").unwrap_err(),
        CoreError::AeadOpenFailed
    );
}

#[test]
fn mvk_and_cas_reject_nonzero_padding_and_origin_hash() {
    use chacha20poly1305::KeyInit;
    use chacha20poly1305::aead::{Aead, Payload};

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let domain = VaultDomain::Mail;
    let aad = b"mvk-pad-check";
    let valid_mvk_hdr = seal_header_blob_mvk(&mvk, domain, epoch, b"hello", aad).unwrap();
    assert_eq!(
        unseal_header_blob_mvk(&mvk, domain, &valid_mvk_hdr, aad)
            .unwrap()
            .as_slice(),
        b"hello"
    );

    let mut raw_mvk = *valid_mvk_hdr.as_bytes();
    let subkey = mvk.derive_epoch_symmetric_key(domain, epoch);
    let nonce = XNonce::try_from(&raw_mvk[24..48]).unwrap();
    let mut full_aad = Vec::from(&raw_mvk[..48]);
    full_aad.extend_from_slice(aad);
    let cipher = XChaCha20Poly1305::new(subkey.as_bytes().into());
    let mut plain_frame = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &raw_mvk[48..],
                aad: &full_aad,
            },
        )
        .unwrap();
    let last_idx = plain_frame.len() - 1;
    plain_frame[last_idx] = 0x7F;
    let forged_ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plain_frame,
                aad: &full_aad,
            },
        )
        .unwrap();
    raw_mvk[48..].copy_from_slice(&forged_ct);
    let dirty_pad_hdr = HeaderBlob::from_array(raw_mvk);
    assert_eq!(
        unseal_header_blob_mvk(&mvk, domain, &dirty_pad_hdr, aad).unwrap_err(),
        CoreError::MalformedEnvelope
    );

    let cas_seed = [0x99u8; 32];
    let acct_uuid = [0x11u8; 16];
    let chunk_id = [0x22u8; 16];
    let mut scratch = vec![0u8; CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD];
    let mut cas_chunk = CasChunk::zeroed();
    seal_cas_chunk_into(
        epoch,
        &cas_seed,
        &acct_uuid,
        &chunk_id,
        0,
        b"attachment-bytes",
        &mut scratch,
        &mut cas_chunk,
    )
    .unwrap();
    assert_eq!(
        unseal_cas_chunk(&cas_seed, &acct_uuid, &chunk_id, 0, &cas_chunk)
            .unwrap()
            .as_slice(),
        b"attachment-bytes"
    );

    let cek = derive_cas_chunk_key(&cas_seed, 0);
    let cas_raw = cas_chunk.as_mut_bytes();
    let cas_nonce = XNonce::try_from(&cas_raw[6..30]).unwrap();
    let mut cas_aad = [0u8; 62];
    cas_aad[0..30].copy_from_slice(&cas_raw[0..30]);
    cas_aad[30..46].copy_from_slice(&acct_uuid);
    cas_aad[46..62].copy_from_slice(&chunk_id);
    let cas_cipher = XChaCha20Poly1305::new((&*cek).into());
    let mut cas_frame = cas_cipher
        .decrypt(
            &cas_nonce,
            Payload {
                msg: &cas_raw[30..],
                aad: &cas_aad,
            },
        )
        .unwrap();
    let cas_last = cas_frame.len() - 1;
    cas_frame[cas_last] = 0x01;
    let cas_forged_ct = cas_cipher
        .encrypt(
            &cas_nonce,
            Payload {
                msg: &cas_frame,
                aad: &cas_aad,
            },
        )
        .unwrap();
    cas_raw[30..].copy_from_slice(&cas_forged_ct);
    assert_eq!(
        unseal_cas_chunk(&cas_seed, &acct_uuid, &chunk_id, 0, &cas_chunk).unwrap_err(),
        CoreError::MalformedEnvelope
    );

    let fk_a = [0x33u8; 32];
    let fk_b = [0x44u8; 32];
    let h1 = compute_sender_origin_hash(&fk_a, "  Alice.Sender+tag@Example.ORG ");
    let h2 = compute_sender_origin_hash(&fk_a, "alice.sender@example.org");
    let h_other_key = compute_sender_origin_hash(&fk_b, "alice.sender@example.org");
    assert_eq!(h1, h2);
    assert_ne!(h1, h_other_key);

    let mut expected_mac = HmacSha256::new_from_slice(&fk_a).unwrap();
    expected_mac.update(b"elektrine-sender-origin-v1|alice.sender@example.org");
    assert_eq!(&h1[..], expected_mac.finalize().into_bytes().as_slice());

    let (pk_bundle, _) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let kt_vk = mvk.derive_epoch_leaf_verifying_key(epoch).unwrap();
    let kt_hex = HEXLOWER.encode(kt_vk.as_bytes());
    let parsed_vk = parse_kt_verifying_key_hex(&format!("0x{kt_hex}")).unwrap();
    pk_bundle.verify_merkle_leaf(&parsed_vk).unwrap();
    assert!(parse_kt_verifying_key_hex("deadbeef").is_err());

    let (rsa_sk, _) = generate_rsa_2048_spki_keypair().unwrap();
    let rsa_pk = rsa_sk.to_public_key();
    let blind_out = blind_rsa_pss_sha256(&rsa_pk, b"maid-vpn-token-32b-test-payload!").unwrap();
    let signed = blind_sign_privacy_pass_voucher(
        &rsa_sk,
        &BlindedVoucherRequest {
            blinded_msg: blind_out.blinded_msg.clone(),
        },
    )
    .unwrap();
    let sig = unblind_rsa_pss_sha256(
        &rsa_pk,
        &signed.blind_sig,
        &blind_out.r_inv_be,
        &blind_out.em,
    )
    .unwrap();
    assert_eq!(sig.len(), 256);

    let mut bad_blind_sig = signed.blind_sig.clone();
    bad_blind_sig[255] ^= 0x01;
    assert_eq!(
        unblind_rsa_pss_sha256(&rsa_pk, &bad_blind_sig, &blind_out.r_inv_be, &blind_out.em)
            .unwrap_err(),
        CoreError::PrivacyPassVerificationFailed
    );

    let all_ff = vec![0xFFu8; 256];
    assert_eq!(
        unblind_rsa_pss_sha256(&rsa_pk, &all_ff, &blind_out.r_inv_be, &blind_out.em).unwrap_err(),
        CoreError::BlindSignatureMathError
    );
}

#[test]
fn sealed_mail_header_binary_roundtrip_and_utf8_clamping() {
    let long_utf8_from = format!("🦀{}@elektrine.com", "a".repeat(200));
    let long_utf8_to = format!("🚀{}@elektrine.com", "b".repeat(200));
    let long_utf8_deliv = format!("🔐{}+tag@elektrine.com", "c".repeat(200));
    let long_utf8_subj = "日本語の件名🎉".repeat(30);
    let long_msg_id = format!("<{}@elektrine.com>", "m".repeat(150));

    let hdr = SealedMailHeader {
        from: long_utf8_from.clone(),
        to: long_utf8_to.clone(),
        delivered_to: long_utf8_deliv.clone(),
        subject: long_utf8_subj.clone(),
        exact_timestamp_ms: 1_794_500_000_123,
        message_id: long_msg_id.clone(),
        auth_results: MailAuthResults {
            spf_pass: true,
            dkim_pass: false,
            dmarc_pass: true,
            tls13_verified: true,
            dane_or_mtasts_verified: false,
            rspamd_score_milli: -425,
        },
        franking_stamp: FrankingStamp {
            payload_blake3: [0xA5u8; 32],
            server_hmac_sha256: [0x5Au8; 32],
        },
        cas_master_seed: [0x7Eu8; 32],
        cas_chunk_count: 17,
    };

    let encoded = encode_sealed_mail_header(&hdr).expect("encode header");
    assert_eq!(encoded[0], SEALED_MAIL_HEADER_VERSION_V1);
    assert!(encoded.len() <= HYBRID_HEADER_MAX_PAYLOAD_LEN);
    assert!(encoded.len() <= 760);

    let decoded = decode_sealed_mail_header(&encoded).expect("decode header");
    assert_eq!(decoded.from, truncate_utf8_str(&long_utf8_from, 120));
    assert_eq!(decoded.to, truncate_utf8_str(&long_utf8_to, 120));
    assert_eq!(
        decoded.delivered_to,
        truncate_utf8_str(&long_utf8_deliv, 120)
    );
    assert_eq!(decoded.subject, truncate_utf8_str(&long_utf8_subj, 180));
    assert_eq!(decoded.message_id, truncate_utf8_str(&long_msg_id, 96));
    assert_eq!(decoded.exact_timestamp_ms, hdr.exact_timestamp_ms);
    assert_eq!(decoded.auth_results, hdr.auth_results);
    assert_eq!(decoded.franking_stamp, hdr.franking_stamp);
    assert_eq!(decoded.cas_master_seed, hdr.cas_master_seed);
    assert_eq!(decoded.cas_chunk_count, hdr.cas_chunk_count);

    let mut bad_ver = encoded.to_vec();
    bad_ver[0] = 0x02;
    assert_eq!(
        decode_sealed_mail_header(&bad_ver).unwrap_err(),
        CoreError::MalformedEnvelope
    );

    assert_eq!(
        decode_sealed_mail_header(&encoded[..encoded.len() - 1]).unwrap_err(),
        CoreError::MalformedEnvelope
    );

    let mut with_extra = encoded.to_vec();
    with_extra.push(0x00);
    assert_eq!(
        decode_sealed_mail_header(&with_extra).unwrap_err(),
        CoreError::MalformedEnvelope
    );
}

#[test]
fn rsa_2048_bit_floor_rejects_1024_bit_keys() {
    use rsa::pkcs8::EncodePublicKey;

    let mut rng = CoreRng;
    let weak_sk = RsaPrivateKey::new(&mut rng, 1024).unwrap();
    let weak_pk = RsaPublicKey::from(&weak_sk);
    let weak_der = weak_pk.to_public_key_der().unwrap();
    let weak_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
        BASE64.encode(weak_der.as_bytes())
    );

    assert_eq!(
        parse_rsa_public_key_pem(&weak_pem).unwrap_err(),
        CoreError::InvalidPublicKeyBundle
    );
    assert_eq!(
        blind_rsa_pss_sha256(&weak_pk, b"token").err(),
        Some(CoreError::BlindSignatureMathError)
    );
    assert_eq!(
        unblind_rsa_pss_sha256(&weak_pk, &[1u8; 128], &[1u8; 128], &[1u8; 128]).unwrap_err(),
        CoreError::BlindSignatureMathError
    );
}

#[test]
fn nfkc_email_delimiter_bypass_and_burner_domain_validation() {
    for malicious in [
        "alice\u{FF1C}bob@elektrine.com",
        "alice\u{FF1E}bob@elektrine.com",
        "alice\u{FF02}bob@elektrine.com",
        "alice\u{FF3C}bob@elektrine.com",
        "alice\u{00A0}bob@elektrine.com",
        "alice\r\nbob@elektrine.com",
    ] {
        assert_eq!(
            normalize_canonical_email(malicious).unwrap_err(),
            CoreError::InvalidCanonicalEmail,
            "NFKC-normalized delimiter/whitespace {malicious:?} must be rejected"
        );
    }

    let mk = [0x33u8; 64];
    let acct = [0x44u8; 16];
    for bad_domain in [
        "elektrine.com\r\nBcc: evil@attacker.org",
        "elektrine.com evil.org",
        "user@elektrine.com",
        "-bad.elektrine.com",
        "bad-.elektrine.com",
        "a..elektrine.com",
        ".elektrine.com",
        "elektrine.com.",
        "nodot",
    ] {
        assert_eq!(
            encode_stateless_burner_alias(&mk, &acct, 0, bad_domain).unwrap_err(),
            CoreError::BurnerAliasEncodingFailed,
            "invalid burner domain {bad_domain:?} must be rejected"
        );
    }
}

#[test]
fn padme_length_handles_usize_max_without_overflow() {
    assert_eq!(padme_length(usize::MAX, 512), usize::MAX);
    assert_eq!(padme_length(usize::MAX - 10, 512), usize::MAX);
}

#[test]
fn kt_checked_enforces_freshness_and_v2_epoch() {
    use ed25519_dalek::{Signer, SigningKey};

    let signing = SigningKey::from_bytes(&[0x77u8; 32]);
    let verifying = signing.verifying_key();
    let email = "alice@elektrine.com";
    let fp = [0xABu8; 32];
    let addr_hash = sha256_bytes(b"elektrine-kt:alice@elektrine.com");
    let now_ms: u64 = 1_780_000_000_000;

    let mut leaf_v2 = Vec::with_capacity(1 + 32 + 1 + 1 + 1 + 32 + 8);
    leaf_v2.push(2u8);
    leaf_v2.extend_from_slice(&addr_hash);
    leaf_v2.push(3u8);
    leaf_v2.push(4u8); // epoch = 4
    leaf_v2.push(32u8);
    leaf_v2.extend_from_slice(&fp);
    leaf_v2.extend_from_slice(&now_ms.to_be_bytes());

    let mut leaf_in = Vec::with_capacity(1 + leaf_v2.len());
    leaf_in.push(0x00);
    leaf_in.extend_from_slice(&leaf_v2);
    let root = sha256_bytes(&leaf_in);

    let sign_sth = |ts: u64| -> [u8; 64] {
        let mut msg = Vec::new();
        msg.extend_from_slice(b"elektrine-kt-head-v1");
        msg.extend_from_slice(&1u64.to_be_bytes());
        msg.extend_from_slice(&root);
        msg.extend_from_slice(&ts.to_be_bytes());
        signing.sign(&msg).to_bytes()
    };

    let window = KtFreshnessWindow {
        now_ms,
        max_past_age_ms: 86_400_000,
        max_future_skew_ms: 300_000,
    };

    let sig_ok = sign_sth(now_ms);
    let verified = verify_kt_inclusion_proof_checked(
        &verifying,
        email,
        3,
        &fp,
        Some(4),
        Some(window),
        1,
        &root,
        now_ms,
        &sig_ok,
        &leaf_v2,
        0,
        &[],
    )
    .expect("fresh v2 leaf with matching epoch must verify");
    assert_eq!(verified.leaf_epoch, Some(4));

    assert_eq!(
        verify_kt_inclusion_proof_checked(
            &verifying,
            email,
            3,
            &fp,
            Some(3),
            Some(window),
            1,
            &root,
            now_ms,
            &sig_ok,
            &leaf_v2,
            0,
            &[],
        )
        .unwrap_err(),
        CoreError::EpochMismatch {
            expected: 3,
            actual: 4
        }
    );

    let stale_ts = now_ms - 86_400_001;
    let sig_stale = sign_sth(stale_ts);
    assert!(
        verify_kt_inclusion_proof_checked(
            &verifying,
            email,
            3,
            &fp,
            Some(4),
            Some(window),
            1,
            &root,
            stale_ts,
            &sig_stale,
            &leaf_v2,
            0,
            &[],
        )
        .is_err()
    );

    let future_ts = now_ms + 300_001;
    let sig_future = sign_sth(future_ts);
    assert!(
        verify_kt_inclusion_proof_checked(
            &verifying,
            email,
            3,
            &fp,
            Some(4),
            Some(window),
            1,
            &root,
            future_ts,
            &sig_future,
            &leaf_v2,
            0,
            &[],
        )
        .is_err()
    );
}

#[test]
fn kt_v1_leaf_enforces_epoch_1_binding() {
    use ed25519_dalek::{Signer, SigningKey};

    let signing = SigningKey::from_bytes(&[0x66u8; 32]);
    let verifying = signing.verifying_key();
    let email = "bob@elektrine.com";
    let fp = [0xCDu8; 32];
    let addr_hash = sha256_bytes(b"elektrine-kt:bob@elektrine.com");
    let now_ms: u64 = 1_780_000_000_000;

    let mut leaf_v1 = Vec::with_capacity(1 + 32 + 1 + 1 + 32 + 8);
    leaf_v1.push(1u8);
    leaf_v1.extend_from_slice(&addr_hash);
    leaf_v1.push(3u8);
    leaf_v1.push(32u8);
    leaf_v1.extend_from_slice(&fp);
    leaf_v1.extend_from_slice(&now_ms.to_be_bytes());

    let mut leaf_in = Vec::with_capacity(1 + leaf_v1.len());
    leaf_in.push(0x00);
    leaf_in.extend_from_slice(&leaf_v1);
    let root = sha256_bytes(&leaf_in);

    let mut msg = Vec::new();
    msg.extend_from_slice(b"elektrine-kt-head-v1");
    msg.extend_from_slice(&1u64.to_be_bytes());
    msg.extend_from_slice(&root);
    msg.extend_from_slice(&now_ms.to_be_bytes());
    let sig = signing.sign(&msg).to_bytes();

    let ok = verify_kt_inclusion_proof_checked(
        &verifying,
        email,
        3,
        &fp,
        Some(1),
        None,
        1,
        &root,
        now_ms,
        &sig,
        &leaf_v1,
        0,
        &[],
    )
    .expect("v1 leaf must verify when expected_epoch is Some(1)");
    assert_eq!(ok.leaf_epoch, None);
    assert_eq!(ok.authenticated_epoch(), 1);

    for forged_epoch in [2u8, 5u8, 255u8] {
        let err = verify_kt_inclusion_proof_checked(
            &verifying,
            email,
            3,
            &fp,
            Some(forged_epoch),
            None,
            1,
            &root,
            now_ms,
            &sig,
            &leaf_v1,
            0,
            &[],
        )
        .unwrap_err();
        assert_eq!(
            err,
            CoreError::EpochMismatch {
                expected: forged_epoch,
                actual: 1,
            }
        );
    }
}

#[test]
fn outbound_seal_key_bundle_signature_binds_classical_and_xwing_keys() {
    let key = OutboundEphemeralSealKey::generate().unwrap();
    assert!(verify_outbound_bundle_seal_key_descriptor(
        key.key_id(),
        "X25519-XChaCha20-Poly1305",
        key.public_key_bytes(),
        OUTBOUND_XWING_SEAL_KEY_ALG,
        key.xwing_public_key_bytes(),
        key.ed25519_public_key_bytes(),
        key.bundle_signature_bytes(),
    ));

    let mut tampered_xwing = *key.xwing_public_key_bytes();
    tampered_xwing[0] ^= 0xFF;
    assert!(!verify_outbound_bundle_seal_key_descriptor(
        key.key_id(),
        "X25519-XChaCha20-Poly1305",
        key.public_key_bytes(),
        OUTBOUND_XWING_SEAL_KEY_ALG,
        &tampered_xwing,
        key.ed25519_public_key_bytes(),
        key.bundle_signature_bytes(),
    ));

    let mut tampered_sig = *key.bundle_signature_bytes();
    tampered_sig[0] ^= 0x01;
    assert!(!verify_outbound_bundle_seal_key_descriptor(
        key.key_id(),
        "X25519-XChaCha20-Poly1305",
        key.public_key_bytes(),
        OUTBOUND_XWING_SEAL_KEY_ALG,
        key.xwing_public_key_bytes(),
        key.ed25519_public_key_bytes(),
        &tampered_sig,
    ));
}
