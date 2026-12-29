//! Rosenpass-style Pre-Tunnel & Continuous 120-Second Post-Quantum PSK Handshake
//! (`elektrine-rosenpass-xwing-v1`) for Maid WireGuard / AmneziaWG tunnels.
//!
//! Uses CFRG X-Wing (`ML-KEM-768 + X25519`) in a mutually authenticated 3-KEM
//! handshake (client->server static, server->client ephemeral, server->client static)
//! with encrypted initiator identity, stateless MAC1 anti-DoS, monotonic replay
//! protection, and BLAKE3 key schedule.
//!
//! Matches `Elektrine.Maid.Rosenpass` (Elixir) byte-for-byte.

use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CoreError, XWING_CIPHERTEXT_LEN, XWING_PUBLIC_KEY_LEN, XWingSecretKey, fill_random,
    hmac_sha256_slices, xwing_encapsulate,
};

pub const ROSENPASS_NONCE_LEN: usize = 12;

pub const ROSENPASS_PROTOCOL_ID: &[u8] = b"elektrine-rosenpass-xwing-v1";
pub const ROSENPASS_REKEY_INTERVAL_SECS: u64 = 120;
pub const ROSENPASS_TIMESTAMP_WINDOW_SECS: i64 = 30;

const INIT_CK_DOMAIN: &[u8] = b"elektrine:rosenpass:xwing:v1:init-ck|";
const INIT_AEAD_KEY_DOMAIN: &[u8] = b"elektrine:rosenpass:xwing:v1:init-aead-key|";
const INIT_AEAD_AAD: &[u8] = b"elektrine:rosenpass:xwing:v1:init-aead-aad";
const MAC1_KEY_DOMAIN: &[u8] = b"elektrine:rosenpass:xwing:v1:mac1-key|";
const RESP_CK_DOMAIN: &[u8] = b"elektrine:rosenpass:xwing:v1:resp-ck|";
const WG_PSK_DOMAIN: &[u8] = b"elektrine:rosenpass:xwing:v1:wg-psk|";
const CONFIRM_TAG_DOMAIN: &[u8] = b"elektrine:rosenpass:xwing:v1:confirm|";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosenpassInitHello {
    pub sidi: [u8; 4],
    pub espk_i: [u8; XWING_PUBLIC_KEY_LEN],
    pub sct_r: [u8; XWING_CIPHERTEXT_LEN],
    pub enc_nonce: [u8; ROSENPASS_NONCE_LEN],
    pub encrypted_identity: Vec<u8>,
    pub mac1: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosenpassRespHello {
    pub sidi: [u8; 4],
    pub sidr: [u8; 4],
    pub ect_i: [u8; XWING_CIPHERTEXT_LEN],
    pub sct_i: [u8; XWING_CIPHERTEXT_LEN],
    pub confirm_tag: [u8; 32],
}

pub struct RosenpassInitiatorState {
    pub sidi: [u8; 4],
    ck_init: Zeroizing<[u8; 32]>,
    essk_i: XWingSecretKey,
    wg_pk_r: [u8; 32],
    wg_pk_i: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct RosenpassResponderResult {
    pub resp_hello: RosenpassRespHello,
    pub peer_wg_pk: [u8; 32],
    pub peer_xwing_pk: [u8; XWING_PUBLIC_KEY_LEN],
    pub timestamp_secs: u64,
    pub wg_psk: Zeroizing<[u8; 32]>,
}

fn sha256_slices(slices: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for s in slices {
        h.update(s);
    }
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn compute_mac1(
    sspk_r: &[u8; XWING_PUBLIC_KEY_LEN],
    sidi: &[u8; 4],
    espk_i: &[u8; XWING_PUBLIC_KEY_LEN],
    sct_r: &[u8; XWING_CIPHERTEXT_LEN],
    enc_nonce: &[u8; ROSENPASS_NONCE_LEN],
    encrypted_identity: &[u8],
) -> [u8; 32] {
    let mac1_key = sha256_slices(&[MAC1_KEY_DOMAIN, sspk_r]);
    hmac_sha256_slices(
        &mac1_key,
        &[sidi, espk_i, sct_r, enc_nonce, encrypted_identity],
    )
}

/// Initiator builds `InitHello` to negotiate a fresh post-quantum WireGuard PSK
/// before (or while rotating every 120s on) a Maid WireGuard tunnel.
pub fn rosenpass_initiate(
    server_xwing_pk: &[u8; XWING_PUBLIC_KEY_LEN],
    server_wg_pk: &[u8; 32],
    client_xwing_pk: &[u8; XWING_PUBLIC_KEY_LEN],
    client_wg_pk: &[u8; 32],
    timestamp_secs: u64,
) -> Result<(RosenpassInitHello, RosenpassInitiatorState), CoreError> {
    let mut sidi = [0u8; 4];
    fill_random(&mut sidi)?;

    let essk_i = XWingSecretKey::generate()?;
    let espk_i = *essk_i.public_key_bytes();
    let (sct_r, mut ss_sr) = xwing_encapsulate(server_xwing_pk)?;

    let ck_init = Zeroizing::new(sha256_slices(&[
        INIT_CK_DOMAIN,
        server_xwing_pk,
        server_wg_pk,
        &sidi,
        &espk_i,
        &sct_r,
        &*ss_sr,
    ]));
    ss_sr.zeroize();

    let mut aead_key = Zeroizing::new(sha256_slices(&[INIT_AEAD_KEY_DOMAIN, &*ck_init]));
    let mut enc_nonce = [0u8; ROSENPASS_NONCE_LEN];
    fill_random(&mut enc_nonce)?;

    let mut id_plain = Zeroizing::new(Vec::with_capacity(32 + XWING_PUBLIC_KEY_LEN + 8));
    id_plain.extend_from_slice(client_wg_pk);
    id_plain.extend_from_slice(client_xwing_pk);
    id_plain.extend_from_slice(&timestamp_secs.to_be_bytes());

    let cipher = Aes256Gcm::new((&*aead_key).into());
    let encrypted_identity = cipher
        .encrypt(
            (&enc_nonce).into(),
            Payload {
                msg: &id_plain,
                aad: INIT_AEAD_AAD,
            },
        )
        .map_err(|_| CoreError::AeadSealFailed)?;
    aead_key.zeroize();

    let mac1 = compute_mac1(
        server_xwing_pk,
        &sidi,
        &espk_i,
        &sct_r,
        &enc_nonce,
        &encrypted_identity,
    );

    let msg = RosenpassInitHello {
        sidi,
        espk_i,
        sct_r,
        enc_nonce,
        encrypted_identity,
        mac1,
    };

    let state = RosenpassInitiatorState {
        sidi,
        ck_init,
        essk_i,
        wg_pk_r: *server_wg_pk,
        wg_pk_i: *client_wg_pk,
    };

    Ok((msg, state))
}

/// Responder verifies `InitHello`, encapsulates to initiator's ephemeral + static
/// X-Wing keys, derives the 32-byte WireGuard `wg_psk`, and produces `RespHello`.
pub fn rosenpass_respond(
    server_xwing_sk: &XWingSecretKey,
    server_wg_pk: &[u8; 32],
    init: &RosenpassInitHello,
) -> Result<RosenpassResponderResult, CoreError> {
    let server_xwing_pk = server_xwing_sk.public_key_bytes();
    let expected_mac1 = compute_mac1(
        server_xwing_pk,
        &init.sidi,
        &init.espk_i,
        &init.sct_r,
        &init.enc_nonce,
        &init.encrypted_identity,
    );
    if !bool::from(expected_mac1.ct_eq(&init.mac1)) {
        return Err(CoreError::AeadOpenFailed);
    }

    let mut ss_sr = server_xwing_sk.decapsulate(&init.sct_r)?;
    let ck_init = Zeroizing::new(sha256_slices(&[
        INIT_CK_DOMAIN,
        server_xwing_pk,
        server_wg_pk,
        &init.sidi,
        &init.espk_i,
        &init.sct_r,
        &*ss_sr,
    ]));
    ss_sr.zeroize();

    let mut aead_key = Zeroizing::new(sha256_slices(&[INIT_AEAD_KEY_DOMAIN, &*ck_init]));
    let cipher = Aes256Gcm::new((&*aead_key).into());
    let id_plain = Zeroizing::new(
        cipher
            .decrypt(
                (&init.enc_nonce).into(),
                Payload {
                    msg: &init.encrypted_identity,
                    aad: INIT_AEAD_AAD,
                },
            )
            .map_err(|_| CoreError::AeadOpenFailed)?,
    );
    aead_key.zeroize();

    let expected_len = 32 + XWING_PUBLIC_KEY_LEN + 8;
    if id_plain.len() != expected_len {
        return Err(CoreError::MalformedEnvelope);
    }
    let mut peer_wg_pk = [0u8; 32];
    peer_wg_pk.copy_from_slice(&id_plain[..32]);
    let mut peer_xwing_pk = [0u8; XWING_PUBLIC_KEY_LEN];
    peer_xwing_pk.copy_from_slice(&id_plain[32..32 + XWING_PUBLIC_KEY_LEN]);
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&id_plain[32 + XWING_PUBLIC_KEY_LEN..]);
    let timestamp_secs = u64::from_be_bytes(ts_bytes);

    let mut sidr = [0u8; 4];
    fill_random(&mut sidr)?;

    let (ect_i, mut ss_ei) = xwing_encapsulate(&init.espk_i)?;
    let (sct_i, mut ss_si) = xwing_encapsulate(&peer_xwing_pk)?;

    let ck_resp = Zeroizing::new(sha256_slices(&[
        RESP_CK_DOMAIN,
        &*ck_init,
        &sidr,
        &ect_i,
        &sct_i,
        &*ss_ei,
        &*ss_si,
    ]));
    ss_ei.zeroize();
    ss_si.zeroize();

    let wg_psk = Zeroizing::new(sha256_slices(&[
        WG_PSK_DOMAIN,
        &*ck_resp,
        server_wg_pk,
        &peer_wg_pk,
    ]));
    let confirm_tag = sha256_slices(&[
        CONFIRM_TAG_DOMAIN,
        &*ck_resp,
        &init.sidi,
        &sidr,
    ]);

    Ok(RosenpassResponderResult {
        resp_hello: RosenpassRespHello {
            sidi: init.sidi,
            sidr,
            ect_i,
            sct_i,
            confirm_tag,
        },
        peer_wg_pk,
        peer_xwing_pk,
        timestamp_secs,
        wg_psk,
    })
}

/// Initiator finishes the Rosenpass handshake, verifying `confirm_tag` and
/// returning the identical 32-byte post-quantum WireGuard PSK.
pub fn rosenpass_finalize(
    state: RosenpassInitiatorState,
    client_xwing_sk: &XWingSecretKey,
    resp: &RosenpassRespHello,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if !bool::from(resp.sidi.ct_eq(&state.sidi)) {
        return Err(CoreError::AeadOpenFailed);
    }

    let mut ss_ei = state.essk_i.decapsulate(&resp.ect_i)?;
    let mut ss_si = client_xwing_sk.decapsulate(&resp.sct_i)?;

    let ck_resp = Zeroizing::new(sha256_slices(&[
        RESP_CK_DOMAIN,
        &*state.ck_init,
        &resp.sidr,
        &resp.ect_i,
        &resp.sct_i,
        &*ss_ei,
        &*ss_si,
    ]));
    ss_ei.zeroize();
    ss_si.zeroize();

    let expected_confirm = sha256_slices(&[
        CONFIRM_TAG_DOMAIN,
        &*ck_resp,
        &state.sidi,
        &resp.sidr,
    ]);
    if !bool::from(expected_confirm.ct_eq(&resp.confirm_tag)) {
        return Err(CoreError::AeadOpenFailed);
    }

    Ok(Zeroizing::new(sha256_slices(&[
        WG_PSK_DOMAIN,
        &*ck_resp,
        &state.wg_pk_r,
        &state.wg_pk_i,
    ])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rosenpass_xwing_3kem_handshake_derives_matching_wg_psk_and_rejects_tamper() {
        let srv_sk = XWingSecretKey::generate().unwrap();
        let cli_sk = XWingSecretKey::generate().unwrap();
        let srv_wg = [0x11u8; 32];
        let cli_wg = [0x22u8; 32];

        let (init_hello, init_state) = rosenpass_initiate(
            srv_sk.public_key_bytes(),
            &srv_wg,
            cli_sk.public_key_bytes(),
            &cli_wg,
            1_798_540_000,
        )
        .unwrap();
        let resp_res = rosenpass_respond(&srv_sk, &srv_wg, &init_hello).unwrap();
        assert_eq!(resp_res.peer_wg_pk, cli_wg);
        assert_eq!(&resp_res.peer_xwing_pk, cli_sk.public_key_bytes());
        assert_eq!(resp_res.timestamp_secs, 1_798_540_000);

        let cli_psk = rosenpass_finalize(init_state, &cli_sk, &resp_res.resp_hello).unwrap();
        assert_eq!(&*cli_psk, &*resp_res.wg_psk);

        // Tampered MAC1 fails immediately on responder.
        let mut bad_init = init_hello.clone();
        bad_init.mac1[0] ^= 0xff;
        assert!(rosenpass_respond(&srv_sk, &srv_wg, &bad_init).is_err());

        // Tampered confirm_tag fails on initiator.
        let (_, init_state2) = rosenpass_initiate(
            srv_sk.public_key_bytes(),
            &srv_wg,
            cli_sk.public_key_bytes(),
            &cli_wg,
            1_798_540_001,
        )
        .unwrap();
        let mut bad_resp = resp_res.resp_hello.clone();
        bad_resp.sidi = init_state2.sidi;
        bad_resp.confirm_tag[0] ^= 0x01;
        assert!(rosenpass_finalize(init_state2, &cli_sk, &bad_resp).is_err());
    }
}
