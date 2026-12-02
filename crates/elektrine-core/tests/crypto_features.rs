mod common;

use common::*;
use ed25519_dalek::{Signer, Verifier};
use elektrine_core::{
    AliasRevokedBitmap, BODY_BLOB_LEN, CAS_CHUNK_LEN, CHAT_FRAME_LEN, CasChunk, CoreError,
    CustodyMode, HEADER_BLOB_LEN, KeyEpoch, MasterVaultKey, PrivacyPassChallenge, VaultDomain,
    VoucherPurpose, blind_privacy_pass_voucher, blind_sign_privacy_pass_voucher,
    compute_franking_stamp, decode_stateless_burner_alias, encode_stateless_burner_alias,
    normalize_canonical_email, seal_body_blob_hybrid, seal_cas_chunk_into, seal_chat_frame_hybrid,
    seal_header_blob_hybrid, seal_header_blob_mvk, unblind_privacy_pass_voucher,
    unseal_body_blob_hybrid, unseal_cas_chunk, unseal_chat_frame_hybrid, unseal_header_blob_hybrid,
    unseal_header_blob_mvk, validate_public_handle, verify_franking_stamp,
    verify_privacy_pass_voucher,
};

#[test]
fn dual_mode_custody_standard_kms_wrap_and_unwrap() {
    let account_uuid = TEST_ACCOUNT_UUID;
    let server_kms_key = TEST_SERVER_KMS_KEY;
    let client_pw = TEST_CLIENT_PASSWORD;

    let mvk = generate_test_mvk();
    let expected_mvk_bytes = mvk.to_zeroizing_bytes();

    let bundle = mvk
        .wrap_for_standard_kms(&account_uuid, client_pw, &server_kms_key)
        .expect("wrap_for_standard_kms should succeed");

    assert_eq!(bundle.encryption_mode, CustodyMode::StandardKms);
    assert!(bundle.wrapped_mvk_kms.is_some());
    assert!(bundle.wrapped_mvk_recovery.is_none());
    bundle
        .validate_invariants()
        .expect("Mode 0 bundle invariants must hold");

    let kms_unwrapped = MasterVaultKey::unwrap_from_standard_kms(
        &account_uuid,
        bundle.wrapped_mvk_kms.as_ref().unwrap(),
        &server_kms_key,
    )
    .expect("unwrap_from_standard_kms should succeed");
    assert_eq!(
        *kms_unwrapped.to_zeroizing_bytes(),
        *expected_mvk_bytes,
        "KMS unwrap must restore exact MVK bytes"
    );

    let client_unwrapped = MasterVaultKey::unwrap_from_standard_client(
        &account_uuid,
        &bundle.wrapped_mvk_client,
        client_pw,
    )
    .expect("unwrap_from_standard_client should succeed");
    assert_eq!(
        *client_unwrapped.to_zeroizing_bytes(),
        *expected_mvk_bytes,
        "Client unwrap must restore exact MVK bytes"
    );

    let mut wrong_kms = server_kms_key;
    wrong_kms[0] ^= 0xff;
    let wrong_kms_res = MasterVaultKey::unwrap_from_standard_kms(
        &account_uuid,
        bundle.wrapped_mvk_kms.as_ref().unwrap(),
        &wrong_kms,
    );
    assert_eq!(wrong_kms_res.unwrap_err(), CoreError::KeyUnwrapFailed);

    let wrong_pw_res = MasterVaultKey::unwrap_from_standard_client(
        &account_uuid,
        &bundle.wrapped_mvk_client,
        b"incorrect-password",
    );
    assert_eq!(wrong_pw_res.unwrap_err(), CoreError::KeyUnwrapFailed);

    let wrong_uuid_res = MasterVaultKey::unwrap_from_standard_client(
        &TEST_SECONDARY_ACCOUNT_UUID,
        &bundle.wrapped_mvk_client,
        client_pw,
    );
    assert_eq!(wrong_uuid_res.unwrap_err(), CoreError::KeyUnwrapFailed);
}

#[test]
fn sovereign_upgrade_erases_kms_and_preserves_mvk() {
    let account_uuid = TEST_ACCOUNT_UUID;
    let server_kms_key = TEST_SERVER_KMS_KEY;
    let client_pw = TEST_CLIENT_PASSWORD;
    let prf_secret = TEST_WEBAUTHN_PRF;
    let recovery_seed = TEST_RECOVERY_SEED;

    let mvk = generate_test_mvk();
    let original_mvk_bytes = mvk.to_zeroizing_bytes();

    let hist_payload = b"Top secret operational journal entry prior to sovereign migration";
    let hist_blob = seal_header_blob_mvk(
        &mvk,
        VaultDomain::Mail,
        KeyEpoch::INITIAL,
        hist_payload,
        b"aad-hist",
    )
    .expect("sealing historical header blob must succeed");

    let mut bundle = mvk
        .wrap_for_standard_kms(&account_uuid, client_pw, &server_kms_key)
        .expect("wrap_for_standard_kms must succeed");

    let upgrade = MasterVaultKey::upgrade_to_sovereign_zero_knowledge(
        &account_uuid,
        &mut bundle,
        client_pw,
        &prf_secret,
        recovery_seed,
    )
    .expect("upgrade_to_sovereign_zero_knowledge must succeed");

    assert_eq!(bundle.encryption_mode, CustodyMode::SovereignZeroKnowledge);
    assert!(
        bundle.wrapped_mvk_kms.is_none(),
        "wrapped_mvk_kms must be erased (NULL in database)"
    );
    assert!(
        bundle.wrapped_mvk_recovery.is_some(),
        "wrapped_mvk_recovery must be populated"
    );
    bundle
        .validate_invariants()
        .expect("Mode 1 bundle invariants must validate");

    let prf_unwrapped = MasterVaultKey::unwrap_from_sovereign_prf(
        &account_uuid,
        &upgrade.wrapped_mvk_client,
        &prf_secret,
    )
    .expect("unwrap_from_sovereign_prf must succeed");
    assert_eq!(*prf_unwrapped.to_zeroizing_bytes(), *original_mvk_bytes);

    let recovery_unwrapped = MasterVaultKey::unwrap_from_recovery_seed(
        &account_uuid,
        &upgrade.wrapped_mvk_recovery,
        recovery_seed,
    )
    .expect("unwrap_from_recovery_seed must succeed");
    assert_eq!(
        *recovery_unwrapped.to_zeroizing_bytes(),
        *original_mvk_bytes
    );

    let unsealed_hist =
        unseal_header_blob_mvk(&prf_unwrapped, VaultDomain::Mail, &hist_blob, b"aad-hist")
            .expect("unseal_header_blob_mvk must succeed on historical blob");
    assert_eq!(&*unsealed_hist, hist_payload);

    let bad_seed = "abandon ability able about above absent absorb abstract absurd abuse access";
    let bad_seed_res = MasterVaultKey::unwrap_from_recovery_seed(
        &account_uuid,
        &upgrade.wrapped_mvk_recovery,
        bad_seed,
    );
    assert!(matches!(
        bad_seed_res.unwrap_err(),
        CoreError::InvalidRecoverySeedWordCount { found: 11 }
    ));
}

#[test]
fn hkdf_sha256_subkey_tree_derivation_all_seven_domains() {
    let mvk = generate_test_mvk();

    let domains = [
        VaultDomain::Mail,
        VaultDomain::Chat,
        VaultDomain::Engram,
        VaultDomain::Soma,
        VaultDomain::Profile,
        VaultDomain::ApSigning,
        VaultDomain::OpfsSqlite,
    ];

    let mut derived_subkeys = Vec::new();

    for &domain in &domains {
        let subkey = mvk.derive_subkey(domain);
        let bytes = *subkey.as_bytes();

        assert_ne!(bytes, [0u8; 32], "Subkey for {domain:?} must not be zero");

        let subkey_repeat = mvk.derive_subkey(domain);
        assert_eq!(
            bytes,
            *subkey_repeat.as_bytes(),
            "Derivation for {domain:?} must be deterministic"
        );

        derived_subkeys.push((domain, bytes));
    }

    for i in 0..derived_subkeys.len() {
        for j in (i + 1)..derived_subkeys.len() {
            assert_ne!(
                derived_subkeys[i].1, derived_subkeys[j].1,
                "Subkeys for {:?} and {:?} must be distinct",
                derived_subkeys[i].0, derived_subkeys[j].0
            );
        }
    }

    let ap_signing_key = mvk.derive_ap_signing_key();
    let ap_verifying_key = ap_signing_key.verifying_key();
    let ap_payload = b"{\"type\":\"Person\",\"id\":\"https://elektrine.com/ap/alice\"}";
    let ap_signature = ap_signing_key.sign(ap_payload);
    assert!(
        ap_verifying_key.verify(ap_payload, &ap_signature).is_ok(),
        "Derived AP Ed25519 signing key must produce verifiable signatures"
    );
}

#[test]
fn key_epoch_derivation_and_rotation() {
    let mvk = generate_test_mvk();

    let epoch1 = KeyEpoch::INITIAL;
    let epoch2 = epoch1.next().expect("KeyEpoch::next() should succeed");
    assert_eq!(epoch1.as_u8(), 1);
    assert_eq!(epoch2.as_u8(), 2);

    let (pub1, sec1) = mvk
        .derive_epoch_kem_keypair(epoch1)
        .expect("epoch 1 KEM keypair derivation must succeed");
    let (pub2, sec2) = mvk
        .derive_epoch_kem_keypair(epoch2)
        .expect("epoch 2 KEM keypair derivation must succeed");

    assert_eq!(pub1.key_epoch, epoch1);
    assert_eq!(pub2.key_epoch, epoch2);
    assert_eq!(sec1.key_epoch(), epoch1);
    assert_eq!(sec2.key_epoch(), epoch2);

    assert_ne!(pub1.x25519_pk, pub2.x25519_pk);
    assert_ne!(pub1.mlkem768_ek, pub2.mlkem768_ek);
    assert_ne!(pub1.merkle_leaf_sig, pub2.merkle_leaf_sig);

    let leaf_vk1 = mvk
        .derive_epoch_leaf_verifying_key(epoch1)
        .expect("derive epoch 1 leaf verifying key");
    let leaf_vk2 = mvk
        .derive_epoch_leaf_verifying_key(epoch2)
        .expect("derive epoch 2 leaf verifying key");

    pub1.verify_merkle_leaf(&leaf_vk1)
        .expect("epoch 1 Merkle leaf signature must verify");
    pub2.verify_merkle_leaf(&leaf_vk2)
        .expect("epoch 2 Merkle leaf signature must verify");

    assert!(pub2.verify_merkle_leaf(&leaf_vk1).is_err());

    let sym_e1 = mvk.derive_epoch_symmetric_key(VaultDomain::Mail, epoch1);
    let sym_e2 = mvk.derive_epoch_symmetric_key(VaultDomain::Mail, epoch2);
    assert_ne!(sym_e1.as_bytes(), sym_e2.as_bytes());
}

#[test]
fn hybrid_pq_kem_across_uniform_blob_geometries() {
    let epoch = KeyEpoch::INITIAL;
    let (pub_bundle, sec_bundle) = generate_test_hybrid_keypair(epoch);

    let header_payload = canonical_payload_bytes(500);
    let header_aad = b"aad-header-context-v1";
    let header_blob = seal_header_blob_hybrid(&pub_bundle, &header_payload, header_aad)
        .expect("seal_header_blob_hybrid must succeed");
    assert_eq!(
        header_blob.as_bytes().len(),
        HEADER_BLOB_LEN,
        "HeaderBlob must equal 2,048 bytes"
    );
    assert_eq!(header_blob.key_epoch().unwrap(), epoch);

    let unsealed_header = unseal_header_blob_hybrid(&sec_bundle, &header_blob, header_aad)
        .expect("unseal_header_blob_hybrid must succeed");
    assert_eq!(&*unsealed_header, &header_payload);

    let body_payload = canonical_payload_bytes(10_000);
    let body_aad = b"aad-body-context-v1";
    let body_blob = seal_body_blob_hybrid(&pub_bundle, &body_payload, body_aad)
        .expect("seal_body_blob_hybrid must succeed");
    assert_eq!(
        body_blob.as_bytes().len(),
        BODY_BLOB_LEN,
        "BodyBlob must equal 65,536 bytes"
    );
    assert_eq!(body_blob.key_epoch().unwrap(), epoch);

    let unsealed_body = unseal_body_blob_hybrid(&sec_bundle, &body_blob, body_aad)
        .expect("unseal_body_blob_hybrid must succeed");
    assert_eq!(&*unsealed_body, &body_payload);

    let chat_payload = canonical_payload_bytes(1_000);
    let chat_aad = b"aad-chat-frame-v1";
    let chat_frame = seal_chat_frame_hybrid(&pub_bundle, &chat_payload, chat_aad)
        .expect("seal_chat_frame_hybrid must succeed");
    assert_eq!(
        chat_frame.as_bytes().len(),
        CHAT_FRAME_LEN,
        "ChatFrame must equal 4,096 bytes"
    );
    assert_eq!(chat_frame.key_epoch().unwrap(), epoch);

    let unsealed_chat = unseal_chat_frame_hybrid(&sec_bundle, &chat_frame, chat_aad)
        .expect("unseal_chat_frame_hybrid must succeed");
    assert_eq!(&*unsealed_chat, &chat_payload);

    let cas_master_seed = [0x5au8; 32];
    let account_uuid = TEST_ACCOUNT_UUID;
    let chunk_id = [0x6bu8; 16];
    let chunk_index = 0u32;
    let cas_payload = canonical_payload_bytes(250_000);
    let mut scratch_frame = vec![0u8; 1_048_530];
    let mut cas_chunk = CasChunk::zeroed();

    seal_cas_chunk_into(
        epoch,
        &cas_master_seed,
        &account_uuid,
        &chunk_id,
        chunk_index,
        &cas_payload,
        &mut scratch_frame,
        &mut cas_chunk,
    )
    .expect("seal_cas_chunk_into must succeed");

    assert_eq!(cas_chunk.as_bytes().len(), CAS_CHUNK_LEN);
    let unsealed_cas = unseal_cas_chunk(
        &cas_master_seed,
        &account_uuid,
        &chunk_id,
        chunk_index,
        &cas_chunk,
    )
    .expect("unseal_cas_chunk must succeed");
    assert_eq!(&*unsealed_cas, &cas_payload);
}

#[test]
fn canonical_email_normalization_strips_subaddress_tags() {
    let raw = "   Bob.Jones+Newsletter.2026@Example.COM   ";
    let canonical = normalize_canonical_email(raw).expect("email normalization must succeed");

    assert_eq!(
        canonical.delivered_to, "bob.jones+newsletter.2026@example.com",
        "delivered_to must preserve +subaddress tag and apply lowercase"
    );
    assert_eq!(
        canonical.routing_address, "bob.jones@example.com",
        "routing_address must strip +tag for routing"
    );
    assert_eq!(
        canonical.catchall_wildcard, "*@example.com",
        "catchall_wildcard must format *@domain"
    );
    assert_eq!(canonical.subaddress_tag.as_deref(), Some("newsletter.2026"));
    assert_eq!(canonical.domain, "example.com");

    let simple = normalize_canonical_email("alice@elektrine.com").unwrap();
    assert_eq!(simple.delivered_to, "alice@elektrine.com");
    assert_eq!(simple.routing_address, "alice@elektrine.com");
    assert!(simple.subaddress_tag.is_none());

    assert!(normalize_canonical_email("").is_err());
    assert!(normalize_canonical_email("no-domain").is_err());
    assert!(normalize_canonical_email("foo@bar@baz.com").is_err());
    assert!(normalize_canonical_email("bad domain@foo.com").is_err());
    assert!(normalize_canonical_email("<injected>@foo.com").is_err());
}

#[test]
fn clean_public_handle_validation_and_reserved_routes() {
    assert_eq!(validate_public_handle("alice_99").unwrap(), "alice_99");
    assert_eq!(validate_public_handle("bob-dev").unwrap(), "bob-dev");
    assert_eq!(validate_public_handle("alice").unwrap(), "alice");

    assert!(matches!(
        validate_public_handle("@alice").unwrap_err(),
        CoreError::InvalidPublicHandle(_)
    ));

    assert!(matches!(
        validate_public_handle("alice/sub").unwrap_err(),
        CoreError::InvalidPublicHandle(_)
    ));

    assert!(matches!(
        validate_public_handle("alice.dev").unwrap_err(),
        CoreError::InvalidPublicHandle(_)
    ));

    assert!(validate_public_handle("a").is_err());
    assert!(validate_public_handle(&"a".repeat(33)).is_err());

    let reserved_routes = [
        "login",
        "logout",
        "register",
        "signup",
        "settings",
        "status",
        "api",
        "ap",
        "mail",
        "chat",
        "engram",
        "soma",
        "rake",
        "maid",
        ".well-known",
        "well-known",
        "admin",
        "abuse",
        "postmaster",
    ];

    for &reserved in &reserved_routes {
        assert_eq!(
            validate_public_handle(reserved).unwrap_err(),
            CoreError::ReservedRouteCollision,
            "Reserved route '{reserved}' must trigger ReservedRouteCollision"
        );
    }
}

#[test]
fn stateless_aes_siv_burner_alias_and_revocation_bitmap() {
    let master_key = TEST_ALIAS_MASTER_KEY;
    let account_uuid = TEST_ACCOUNT_UUID;
    let alias_index = 5u16;
    let burner_domain = "alias-one.example";

    let encoded =
        encode_stateless_burner_alias(&master_key, &account_uuid, alias_index, burner_domain)
            .expect("encode_stateless_burner_alias must succeed");

    assert!(encoded.ends_with("@alias-one.example"));
    let local_part = encoded.split('@').next().unwrap();
    assert!(
        local_part.len() <= 64,
        "Local part must not exceed RFC 5321 64-character limit (got {})",
        local_part.len()
    );

    let decoded = decode_stateless_burner_alias(&master_key, &encoded, None)
        .expect("decode_stateless_burner_alias must succeed");
    assert_eq!(decoded.account_uuid, account_uuid);
    assert_eq!(decoded.alias_index, alias_index);

    let cross_domain_forgery = format!("{local_part}@alias-two.example");
    assert_eq!(
        decode_stateless_burner_alias(&master_key, &cross_domain_forgery, None).unwrap_err(),
        CoreError::BurnerAliasInvalidToken
    );

    let mut bitmap = AliasRevokedBitmap::default();
    assert_eq!(bitmap.revoked_count(), 0);
    assert!(!bitmap.is_revoked(alias_index));

    let decoded_with_bm =
        decode_stateless_burner_alias(&master_key, &encoded, Some(&bitmap)).unwrap();
    assert_eq!(decoded_with_bm.alias_index, alias_index);

    bitmap.revoke(alias_index).expect("revoke index 5");
    assert!(bitmap.is_revoked(alias_index));
    assert_eq!(bitmap.revoked_count(), 1);

    assert_eq!(
        decode_stateless_burner_alias(&master_key, &encoded, Some(&bitmap)).unwrap_err(),
        CoreError::BurnerAliasRevoked { alias_index }
    );
}

#[test]
fn privacy_pass_blind_rsa_voucher_roundtrip() {
    let (issuer_sk, issuer_pk) = generate_test_rsa_keypair(2048);
    let epoch_id = 20261112;
    let purpose = VoucherPurpose::MaidVpnExit;

    let challenge =
        PrivacyPassChallenge::generate(epoch_id, purpose).expect("challenge generation");

    let (blind_req, blind_state) =
        blind_privacy_pass_voucher(&issuer_pk, &challenge).expect("blinding voucher");

    let blind_resp =
        blind_sign_privacy_pass_voucher(&issuer_sk, &blind_req).expect("blind signing voucher");

    let unblinded = unblind_privacy_pass_voucher(&issuer_pk, &challenge, blind_state, &blind_resp)
        .expect("unblinding voucher");

    assert_ne!(blind_req.blinded_msg, unblinded.signature);

    let nullifier = verify_privacy_pass_voucher(&issuer_pk, &unblinded, epoch_id, purpose)
        .expect("verify_privacy_pass_voucher must succeed");

    assert_eq!(nullifier, unblinded.replay_nullifier_sha256());

    let mismatch_epoch = epoch_id + 1;
    let epoch_err = verify_privacy_pass_voucher(&issuer_pk, &unblinded, mismatch_epoch, purpose);
    assert!(matches!(
        epoch_err.unwrap_err(),
        CoreError::VoucherEpochMismatch { .. }
    ));
}

#[test]
fn blake3_franking_stamp_computation_and_verification() {
    let server_franking_key = [0x5fu8; 32];
    let sender_email = "alice@elektrine.com";
    let sender_origin_hash = *blake3::hash(sender_email.as_bytes()).as_bytes();
    let sanitized_body = b"Sanitized email payload body content without tracking pixels.";

    let stamp = compute_franking_stamp(&server_franking_key, &sender_origin_hash, sanitized_body);

    assert!(
        verify_franking_stamp(
            &server_franking_key,
            &sender_origin_hash,
            sanitized_body,
            &stamp
        ),
        "Franking stamp must verify on unmodified body and authentic origin hash"
    );

    let mut tampered_body = sanitized_body.to_vec();
    tampered_body.push(b'!');
    assert!(
        !verify_franking_stamp(
            &server_franking_key,
            &sender_origin_hash,
            &tampered_body,
            &stamp
        ),
        "Franking stamp must reject tampered body"
    );

    let mut forged_origin_hash = sender_origin_hash;
    forged_origin_hash[0] ^= 0x01;
    assert!(
        !verify_franking_stamp(
            &server_franking_key,
            &forged_origin_hash,
            sanitized_body,
            &stamp
        ),
        "Franking stamp must reject forged origin hash"
    );

    let mut forged_server_key = server_franking_key;
    forged_server_key[0] ^= 0x01;
    assert!(
        !verify_franking_stamp(
            &forged_server_key,
            &sender_origin_hash,
            sanitized_body,
            &stamp
        ),
        "Franking stamp must reject verification with wrong server key"
    );
}
