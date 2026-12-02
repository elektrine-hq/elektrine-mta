mod common;

use common::*;
use elektrine_core::{
    AliasRevokedBitmap, BODY_BLOB_LEN, CAS_CHUNK_LEN, CAS_CHUNK_MAX_PAYLOAD_LEN,
    CAS_CHUNK_OVERHEAD, CHAT_FRAME_LEN, CasChunk, CoreError, HEADER_BLOB_LEN,
    HYBRID_BODY_MAX_PAYLOAD_LEN, HYBRID_CHAT_MAX_PAYLOAD_LEN, HYBRID_HEADER_MAX_PAYLOAD_LEN,
    HeaderBlob, KeyEpoch, PrivacyPassChallenge, VoucherPurpose, blind_privacy_pass_voucher,
    blind_sign_privacy_pass_voucher, decode_stateless_burner_alias, encode_stateless_burner_alias,
    seal_body_blob_hybrid, seal_cas_chunk_into, seal_chat_frame_hybrid, seal_header_blob_hybrid,
    unblind_privacy_pass_voucher, unseal_body_blob_hybrid, unseal_cas_chunk,
    unseal_chat_frame_hybrid, unseal_header_blob_hybrid, verify_privacy_pass_voucher,
};

#[test]
fn header_payload_capacity_boundary_and_overflow() {
    let epoch = KeyEpoch::INITIAL;
    let (pub_bundle, sec_bundle) = generate_test_hybrid_keypair(epoch);
    let aad = b"aad-header-boundary";

    assert_eq!(HYBRID_HEADER_MAX_PAYLOAD_LEN, 882);

    let max_payload = canonical_payload_bytes(HYBRID_HEADER_MAX_PAYLOAD_LEN);
    let sealed = seal_header_blob_hybrid(&pub_bundle, &max_payload, aad)
        .expect("seal_header_blob_hybrid must succeed at exact 882B limit");
    assert_eq!(sealed.as_bytes().len(), HEADER_BLOB_LEN);

    let unsealed = unseal_header_blob_hybrid(&sec_bundle, &sealed, aad)
        .expect("unseal_header_blob_hybrid must succeed for exact 882B payload");
    assert_eq!(&*unsealed, &max_payload);

    let overflow_payload = canonical_payload_bytes(HYBRID_HEADER_MAX_PAYLOAD_LEN + 1);
    match seal_header_blob_hybrid(&pub_bundle, &overflow_payload, aad) {
        Err(err) => assert_eq!(
            err,
            CoreError::PayloadTooLarge {
                len: 883,
                max: HYBRID_HEADER_MAX_PAYLOAD_LEN,
            }
        ),
        Ok(_) => panic!("seal_header_blob_hybrid must reject 883B payload"),
    }
}

#[test]
fn body_payload_capacity_boundary_and_overflow() {
    let epoch = KeyEpoch::INITIAL;
    let (pub_bundle, sec_bundle) = generate_test_hybrid_keypair(epoch);
    let aad = b"aad-body-boundary";

    assert_eq!(HYBRID_BODY_MAX_PAYLOAD_LEN, 64_370);

    let max_payload = canonical_payload_bytes(HYBRID_BODY_MAX_PAYLOAD_LEN);
    let sealed = seal_body_blob_hybrid(&pub_bundle, &max_payload, aad)
        .expect("seal_body_blob_hybrid must succeed at exact 64,370B limit");
    assert_eq!(sealed.as_bytes().len(), BODY_BLOB_LEN);

    let unsealed = unseal_body_blob_hybrid(&sec_bundle, &sealed, aad)
        .expect("unseal_body_blob_hybrid must succeed for exact 64,370B payload");
    assert_eq!(&*unsealed, &max_payload);

    let overflow_payload = canonical_payload_bytes(HYBRID_BODY_MAX_PAYLOAD_LEN + 1);
    match seal_body_blob_hybrid(&pub_bundle, &overflow_payload, aad) {
        Err(err) => assert_eq!(
            err,
            CoreError::PayloadTooLarge {
                len: 64_371,
                max: HYBRID_BODY_MAX_PAYLOAD_LEN,
            }
        ),
        Ok(_) => panic!("seal_body_blob_hybrid must reject 64,371B payload"),
    }
}

#[test]
fn cas_chunk_capacity_boundary_and_overflow() {
    let epoch = KeyEpoch::INITIAL;
    let cas_master_seed = [0x7eu8; 32];
    let account_uuid = TEST_ACCOUNT_UUID;
    let chunk_id = [0x33u8; 16];
    let chunk_index = 42u32;

    assert_eq!(CAS_CHUNK_MAX_PAYLOAD_LEN, 1_048_526);

    let mut scratch_frame = vec![0u8; CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD];
    let mut out_chunk = CasChunk::zeroed();

    let max_payload = canonical_payload_bytes(CAS_CHUNK_MAX_PAYLOAD_LEN);
    seal_cas_chunk_into(
        epoch,
        &cas_master_seed,
        &account_uuid,
        &chunk_id,
        chunk_index,
        &max_payload,
        &mut scratch_frame,
        &mut out_chunk,
    )
    .expect("seal_cas_chunk_into must succeed at exact 1,048,526B limit");

    let unsealed = unseal_cas_chunk(
        &cas_master_seed,
        &account_uuid,
        &chunk_id,
        chunk_index,
        &out_chunk,
    )
    .expect("unseal_cas_chunk must succeed for exact 1,048,526B payload");
    assert_eq!(&*unsealed, &max_payload);

    let overflow_payload = canonical_payload_bytes(CAS_CHUNK_MAX_PAYLOAD_LEN + 1);
    let err = seal_cas_chunk_into(
        epoch,
        &cas_master_seed,
        &account_uuid,
        &chunk_id,
        chunk_index,
        &overflow_payload,
        &mut scratch_frame,
        &mut out_chunk,
    )
    .unwrap_err();

    assert_eq!(
        err,
        CoreError::PayloadTooLarge {
            len: 1_048_527,
            max: CAS_CHUNK_MAX_PAYLOAD_LEN,
        }
    );
}

#[test]
fn zero_byte_empty_payload_sealing_and_unsealing() {
    let epoch = KeyEpoch::INITIAL;
    let (pub_bundle, sec_bundle) = generate_test_hybrid_keypair(epoch);
    let empty_payload: &[u8] = &[];

    let header_blob = seal_header_blob_hybrid(&pub_bundle, empty_payload, b"aad-empty-hdr")
        .expect("seal_header_blob_hybrid must accept 0-byte payload");
    assert_eq!(header_blob.as_bytes().len(), HEADER_BLOB_LEN);
    let unsealed_hdr = unseal_header_blob_hybrid(&sec_bundle, &header_blob, b"aad-empty-hdr")
        .expect("unseal_header_blob_hybrid must unseal 0-byte payload");
    assert!(unsealed_hdr.is_empty());

    let body_blob = seal_body_blob_hybrid(&pub_bundle, empty_payload, b"aad-empty-body")
        .expect("seal_body_blob_hybrid must accept 0-byte payload");
    assert_eq!(body_blob.as_bytes().len(), BODY_BLOB_LEN);
    let unsealed_body = unseal_body_blob_hybrid(&sec_bundle, &body_blob, b"aad-empty-body")
        .expect("unseal_body_blob_hybrid must unseal 0-byte payload");
    assert!(unsealed_body.is_empty());

    assert_eq!(HYBRID_CHAT_MAX_PAYLOAD_LEN, 2_930);
    let chat_frame = seal_chat_frame_hybrid(&pub_bundle, empty_payload, b"aad-empty-chat")
        .expect("seal_chat_frame_hybrid must accept 0-byte payload");
    assert_eq!(chat_frame.as_bytes().len(), CHAT_FRAME_LEN);
    let unsealed_chat = unseal_chat_frame_hybrid(&sec_bundle, &chat_frame, b"aad-empty-chat")
        .expect("unseal_chat_frame_hybrid must unseal 0-byte payload");
    assert!(unsealed_chat.is_empty());

    let cas_master_seed = [0x12u8; 32];
    let account_uuid = TEST_ACCOUNT_UUID;
    let chunk_id = [0x44u8; 16];
    let mut scratch = vec![0u8; CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD];
    let mut chunk = CasChunk::zeroed();

    seal_cas_chunk_into(
        epoch,
        &cas_master_seed,
        &account_uuid,
        &chunk_id,
        0,
        empty_payload,
        &mut scratch,
        &mut chunk,
    )
    .expect("seal_cas_chunk_into must accept 0-byte payload");

    let unsealed_cas = unseal_cas_chunk(&cas_master_seed, &account_uuid, &chunk_id, 0, &chunk)
        .expect("unseal_cas_chunk must unseal 0-byte payload");
    assert!(unsealed_cas.is_empty());
}

#[test]
fn corrupted_padding_and_ciphertext_rejection() {
    let epoch = KeyEpoch::INITIAL;
    let (pub_bundle, sec_bundle) = generate_test_hybrid_keypair(epoch);
    let payload = b"Sensitive message data with constant-time padding verification";
    let aad = b"aad-padding-test";

    let sealed = seal_header_blob_hybrid(&pub_bundle, payload, aad)
        .expect("seal_header_blob_hybrid must succeed");

    let mut corrupted_bytes = *sealed.as_bytes();
    corrupted_bytes[HEADER_BLOB_LEN - 1] ^= 0x01;

    let corrupted_blob = HeaderBlob::from_slice(&corrupted_bytes).unwrap();
    let unseal_err = unseal_header_blob_hybrid(&sec_bundle, &corrupted_blob, aad).unwrap_err();
    assert_eq!(
        unseal_err,
        CoreError::AeadOpenFailed,
        "Mutating any ciphertext or padding byte must fail Poly1305 authentication"
    );

    let wrong_aad = b"forged-aad-context";
    assert_eq!(
        unseal_header_blob_hybrid(&sec_bundle, &sealed, wrong_aad).unwrap_err(),
        CoreError::AeadOpenFailed,
        "Mismatch in AAD must fail authentication"
    );
}

#[test]
fn burner_alias_index_boundaries_and_fail_closed_checks() {
    let master_key = TEST_ALIAS_MASTER_KEY;
    let account_uuid = TEST_ACCOUNT_UUID;
    let domain = "alias-one.example";

    let alias_0 = encode_stateless_burner_alias(&master_key, &account_uuid, 0, domain)
        .expect("alias index 0 must encode cleanly");
    let decoded_0 = decode_stateless_burner_alias(&master_key, &alias_0, None)
        .expect("alias index 0 must decode cleanly");
    assert_eq!(decoded_0.alias_index, 0);

    let alias_255 = encode_stateless_burner_alias(&master_key, &account_uuid, 255, domain)
        .expect("alias index 255 must encode cleanly");
    let decoded_255 = decode_stateless_burner_alias(&master_key, &alias_255, None)
        .expect("alias index 255 must decode cleanly");
    assert_eq!(decoded_255.alias_index, 255);

    let overflow_enc = encode_stateless_burner_alias(&master_key, &account_uuid, 256, domain);
    assert_eq!(
        overflow_enc.unwrap_err(),
        CoreError::BurnerAliasEncodingFailed,
        "Encoding alias index >= 256 must reject"
    );

    let mut bitmap = AliasRevokedBitmap::default();
    assert!(!bitmap.is_revoked(0));
    assert!(!bitmap.is_revoked(255));

    assert!(
        bitmap.is_revoked(256),
        "Index 256 must fail closed as revoked"
    );
    assert!(
        bitmap.is_revoked(1000),
        "Index 1000 must fail closed as revoked"
    );

    bitmap.revoke(0).unwrap();
    assert!(bitmap.is_revoked(0));
    bitmap.revoke(255).unwrap();
    assert!(bitmap.is_revoked(255));
    assert_eq!(bitmap.revoked_count(), 2);

    assert_eq!(
        bitmap.revoke(256).unwrap_err(),
        CoreError::BurnerAliasRevoked { alias_index: 256 }
    );
}

#[test]
fn privacy_pass_purpose_mismatch_rejection() {
    let (issuer_sk, issuer_pk) = generate_test_rsa_keypair(2048);
    let epoch_id = 20261112;

    let challenge = PrivacyPassChallenge::generate(epoch_id, VoucherPurpose::MaidVpnExit)
        .expect("challenge generation");
    let (blind_req, blind_state) =
        blind_privacy_pass_voucher(&issuer_pk, &challenge).expect("blinding voucher");
    let blind_resp =
        blind_sign_privacy_pass_voucher(&issuer_sk, &blind_req).expect("blind signing voucher");
    let unblinded = unblind_privacy_pass_voucher(&issuer_pk, &challenge, blind_state, &blind_resp)
        .expect("unblinding voucher");

    let mismatch_res = verify_privacy_pass_voucher(
        &issuer_pk,
        &unblinded,
        epoch_id,
        VoucherPurpose::OutboundSmtpQuota,
    );
    assert_eq!(
        mismatch_res.unwrap_err(),
        CoreError::VoucherPurposeMismatch,
        "Voucher purpose mismatch must return CoreError::VoucherPurposeMismatch"
    );
}

#[test]
fn key_epoch_zero_rejection_and_overflow_guard() {
    assert_eq!(
        KeyEpoch::new(0).unwrap_err(),
        CoreError::InvalidKeyEpoch,
        "KeyEpoch::new(0) must reject with InvalidKeyEpoch"
    );

    let epoch_1 = KeyEpoch::new(1).expect("KeyEpoch::new(1) must succeed");
    assert_eq!(epoch_1.as_u8(), 1);

    let epoch_255 = KeyEpoch::new(255).expect("KeyEpoch::new(255) must succeed");
    assert_eq!(epoch_255.as_u8(), 255);

    assert_eq!(
        epoch_255.next().unwrap_err(),
        CoreError::InvalidKeyEpoch,
        "KeyEpoch::next() at 255 must reject with InvalidKeyEpoch"
    );
}
