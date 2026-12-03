use alloc::vec::Vec;
use core::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    CoreError, XWING_CIPHERTEXT_LEN, XWING_PUBLIC_KEY_LEN, XWING_SHARED_SECRET_LEN, fill_random,
    xwing_encapsulate, xwing_encapsulate_deterministic, zeroize_with_fence,
};

type HmacSha512 = Hmac<Sha512>;

const OPRF_CONTEXT: &[u8] = b"OPRFV1-\x00-ristretto255-SHA512";
const OPAQUE_CONTEXT: &[u8] = b"elektrine-monarch-opaque-v1";
const OPAQUE_SERVER_IDENTITY: &[u8] = b"elektrine-monarch-opaque-v1";
const PQ_PREAMBLE_DOMAIN: &[u8] = b"elektrine-pq-opaque-xwing-v1:";
const KSF_SALT: &[u8] = b"elektrine-opaque";
const KSF_M_KIB: u32 = 32_768;
const KSF_T_COST: u32 = 3;
const KSF_P_COST: u32 = 1;

const NOE: usize = 32;
const NPK: usize = 32;
const NH: usize = 64;
const NN: usize = 32;
const N_ENVELOPE: usize = NN + NH;
const N_MASKED_RESPONSE: usize = NPK + N_ENVELOPE;

pub const OPAQUE_KE1_LEN: usize = NOE + NN + NPK;
pub const OPAQUE_KE2_LEN: usize = NOE + NN + N_MASKED_RESPONSE + NN + NPK + NH;
pub const OPAQUE_KE3_LEN: usize = NH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpaqueClientError {
    EntropyUnavailable,
    InvalidPoint,
    InvalidKe2Length,
    InvalidCredentials,
    InvalidServerProof,
    InvalidXwingPublicKey,
    KsfFailed,
    DeriveKeyPairFailed,
    PasswordTooLong,
}

impl fmt::Display for OpaqueClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntropyUnavailable => write!(f, "opaque-entropy-unavailable"),
            Self::InvalidPoint => write!(f, "invalid-ristretto-point"),
            Self::InvalidKe2Length => write!(f, "invalid-opaque-ke2"),
            Self::InvalidCredentials => write!(f, "opaque-invalid-credentials"),
            Self::InvalidServerProof => write!(f, "opaque-invalid-server-proof"),
            Self::InvalidXwingPublicKey => write!(f, "invalid-opaque-xwing-pk"),
            Self::KsfFailed => write!(f, "opaque-ksf-failed"),
            Self::DeriveKeyPairFailed => write!(f, "derive-key-pair-failed"),
            Self::PasswordTooLong => write!(f, "opaque-password-too-long"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for OpaqueClientError {}

struct PqContext {
    ct: [u8; XWING_CIPHERTEXT_LEN],
    ss: Zeroizing<[u8; XWING_SHARED_SECRET_LEN]>,
}

pub struct OpaqueLoginState {
    password: Zeroizing<Vec<u8>>,
    blind: Scalar,
    client_ephem_sk: Scalar,
    ke1: [u8; OPAQUE_KE1_LEN],
    pq_ctx: Option<PqContext>,
}

impl Drop for OpaqueLoginState {
    fn drop(&mut self) {
        self.blind.zeroize();
        self.client_ephem_sk.zeroize();
        self.ke1.zeroize();
        if let Some(pq) = self.pq_ctx.as_mut() {
            zeroize_with_fence(&mut pq.ct);
            zeroize_with_fence(&mut *pq.ss);
        }
    }
}

impl fmt::Debug for OpaqueLoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueLoginState([REDACTED])")
    }
}

pub struct OpaqueLoginStart {
    pub state: OpaqueLoginState,
    pub ke1: [u8; OPAQUE_KE1_LEN],
    pub pq_ct: Option<[u8; XWING_CIPHERTEXT_LEN]>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpaqueLoginFinished {
    #[zeroize(skip)]
    pub ke3: [u8; OPAQUE_KE3_LEN],
    pub session_key: [u8; NH],
    pub export_key: [u8; NH],
    pub kek: [u8; 32],
    #[zeroize(skip)]
    pub pq_ake: bool,
}

impl fmt::Debug for OpaqueLoginFinished {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueLoginFinished([REDACTED])")
    }
}

fn push_i2osp2(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u16::try_from(bytes.len()).expect("OPAQUE length-prefixed field exceeds u16::MAX");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; NH] {
    let mut mac = <HmacSha512 as KeyInit>::new_from_slice(key)
        .expect("HMAC-SHA512 accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hkdf_extract_sha512(salt: &[u8], ikm: &[u8]) -> [u8; NH] {
    let zero_salt = [0u8; NH];
    let eff_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    hmac_sha512(eff_salt, ikm)
}

fn hkdf_expand_sha512(prk: &[u8; NH], info: &[u8], len: usize) -> Vec<u8> {
    let n = len.div_ceil(NH);
    let mut out = Vec::with_capacity(n * NH);
    let mut prev: &[u8] = &[];
    let mut prev_buf = [0u8; NH];
    for counter in 1..=n {
        let mut mac =
            <HmacSha512 as KeyInit>::new_from_slice(prk).expect("HMAC-SHA512 accepts 64-byte PRK");
        mac.update(prev);
        mac.update(info);
        mac.update(&[counter as u8]);
        prev_buf = mac.finalize().into_bytes().into();
        out.extend_from_slice(&prev_buf);
        prev = &prev_buf;
    }
    prev_buf.zeroize();
    out.truncate(len);
    out
}

fn hkdf_expand_label(secret: &[u8; NH], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let full_label_len = 7 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"OPAQUE-");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand_sha512(secret, &info, len)
}

fn expand_message_xmd_sha512(msg: &[u8], dst: &[u8], len_in_bytes: usize) -> Vec<u8> {
    let mut dst_prime = Vec::with_capacity(dst.len() + 1);
    dst_prime.extend_from_slice(dst);
    dst_prime.push(dst.len() as u8);

    let mut hasher = Sha512::new();
    hasher.update([0u8; 128]);
    hasher.update(msg);
    hasher.update((len_in_bytes as u16).to_be_bytes());
    hasher.update([0u8]);
    hasher.update(&dst_prime);
    let b0: [u8; NH] = hasher.finalize().into();

    let mut h1 = Sha512::new();
    h1.update(b0);
    h1.update([1u8]);
    h1.update(&dst_prime);
    let mut prev: [u8; NH] = h1.finalize().into();

    let ell = len_in_bytes.div_ceil(NH);
    let mut out = Vec::with_capacity(ell * NH);
    out.extend_from_slice(&prev);

    for i in 2..=ell {
        let mut xored = [0u8; NH];
        for j in 0..NH {
            xored[j] = b0[j] ^ prev[j];
        }
        let mut hi = Sha512::new();
        hi.update(xored);
        hi.update([i as u8]);
        hi.update(&dst_prime);
        prev = hi.finalize().into();
        out.extend_from_slice(&prev);
    }

    out.truncate(len_in_bytes);
    out
}

fn hash_to_group(msg: &[u8]) -> RistrettoPoint {
    let mut dst = Vec::with_capacity(12 + OPRF_CONTEXT.len());
    dst.extend_from_slice(b"HashToGroup-");
    dst.extend_from_slice(OPRF_CONTEXT);
    let uniform = expand_message_xmd_sha512(msg, &dst, 64);
    let uniform_arr: [u8; 64] = uniform.try_into().expect("64 bytes");
    RistrettoPoint::from_uniform_bytes(&uniform_arr)
}

fn derive_key_pair(seed: &[u8], info: &[u8]) -> Result<(Scalar, [u8; NPK]), OpaqueClientError> {
    let mut dst = Vec::with_capacity(13 + OPRF_CONTEXT.len());
    dst.extend_from_slice(b"DeriveKeyPair");
    dst.extend_from_slice(OPRF_CONTEXT);

    let mut derive_input = Vec::with_capacity(seed.len() + 2 + info.len() + 1);
    derive_input.extend_from_slice(seed);
    push_i2osp2(&mut derive_input, info);
    derive_input.push(0);
    let counter_idx = derive_input.len() - 1;

    for counter in 0u8..=255 {
        derive_input[counter_idx] = counter;
        let uniform = expand_message_xmd_sha512(&derive_input, &dst, 64);
        let uniform_arr: [u8; 64] = uniform.try_into().expect("64 bytes");
        let sk = Scalar::from_bytes_mod_order_wide(&uniform_arr);
        if sk != Scalar::ZERO {
            derive_input.zeroize();
            let pk = (RISTRETTO_BASEPOINT_POINT * sk).compress().to_bytes();
            return Ok((sk, pk));
        }
    }
    derive_input.zeroize();
    Err(OpaqueClientError::DeriveKeyPairFailed)
}

fn decode_nonzero_point(bytes: &[u8]) -> Result<RistrettoPoint, OpaqueClientError> {
    if bytes.len() != NOE || bytes == [0u8; NOE] {
        return Err(OpaqueClientError::InvalidPoint);
    }
    let arr: [u8; NOE] = bytes
        .try_into()
        .map_err(|_| OpaqueClientError::InvalidPoint)?;
    let pt = CompressedRistretto(arr)
        .decompress()
        .ok_or(OpaqueClientError::InvalidPoint)?;
    if pt == RistrettoPoint::default() {
        return Err(OpaqueClientError::InvalidPoint);
    }
    Ok(pt)
}

fn random_nonzero_scalar() -> Result<Scalar, OpaqueClientError> {
    loop {
        let mut wide = Zeroizing::new([0u8; 64]);
        fill_random(&mut *wide).map_err(|_| OpaqueClientError::EntropyUnavailable)?;
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        zeroize_with_fence(&mut *wide);
        if s != Scalar::ZERO {
            return Ok(s);
        }
    }
}

fn finalize_oprf(password: &[u8], blind: &Scalar, evaluated_pt: &RistrettoPoint) -> [u8; NH] {
    let inv_blind = blind.invert();
    let unblinded = (evaluated_pt * inv_blind).compress().to_bytes();
    let mut buf = Vec::with_capacity(2 + password.len() + 2 + NOE + 8);
    push_i2osp2(&mut buf, password);
    push_i2osp2(&mut buf, &unblinded);
    buf.extend_from_slice(b"Finalize");
    let digest: [u8; NH] = Sha512::digest(&buf).into();
    buf.zeroize();
    digest
}

fn derive_randomized_pwd(oprf_output: &[u8; NH]) -> Result<Zeroizing<[u8; NH]>, OpaqueClientError> {
    let mut oprf_hex = Zeroizing::new(HEXLOWER.encode(oprf_output));
    let params = Params::new(KSF_M_KIB, KSF_T_COST, KSF_P_COST, Some(32))
        .map_err(|_| OpaqueClientError::KsfFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut hardened = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(oprf_hex.as_bytes(), KSF_SALT, &mut *hardened)
        .map_err(|_| OpaqueClientError::KsfFailed)?;
    zeroize_with_fence(&mut *oprf_hex);

    let mut ikm = Zeroizing::new(Vec::with_capacity(NH + 32));
    ikm.extend_from_slice(oprf_output);
    ikm.extend_from_slice(&*hardened);
    zeroize_with_fence(&mut *hardened);
    let prk = hkdf_extract_sha512(&[], &ikm);
    Ok(Zeroizing::new(prk))
}

pub fn opaque_kek_from_export_key(export_key: &[u8; NH]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, export_key);
    let mut kek = [0u8; 32];
    hk.expand(b"elektrine:opaque-vault-kek:v1", &mut kek)
        .expect("32-byte HKDF-SHA256 output is always valid");
    kek
}

fn cleartext_credentials(server_pk: &[u8; NPK], client_pk: &[u8; NPK]) -> Vec<u8> {
    let mut out = Vec::with_capacity(NPK + 2 + OPAQUE_SERVER_IDENTITY.len() + 2 + NPK);
    out.extend_from_slice(server_pk);
    push_i2osp2(&mut out, OPAQUE_SERVER_IDENTITY);
    push_i2osp2(&mut out, client_pk);
    out
}

pub fn opaque_login_start(
    password: &[u8],
    server_xwing_pk: Option<&[u8; XWING_PUBLIC_KEY_LEN]>,
) -> Result<OpaqueLoginStart, OpaqueClientError> {
    if password.len() > u16::MAX as usize {
        return Err(OpaqueClientError::PasswordTooLong);
    }
    let blind = random_nonzero_scalar()?;
    let mut client_nonce = [0u8; NN];
    fill_random(&mut client_nonce).map_err(|_| OpaqueClientError::EntropyUnavailable)?;
    let client_ephem_sk = random_nonzero_scalar()?;

    let pq_ctx = match server_xwing_pk {
        Some(pk) => {
            let (ct, ss) = xwing_encapsulate(pk).map_err(|e| match e {
                CoreError::EntropyUnavailable => OpaqueClientError::EntropyUnavailable,
                _ => OpaqueClientError::InvalidXwingPublicKey,
            })?;
            Some(PqContext { ct, ss })
        }
        None => None,
    };

    Ok(build_login_start(
        password,
        blind,
        client_nonce,
        client_ephem_sk,
        pq_ctx,
    ))
}

pub fn opaque_login_start_deterministic(
    password: &[u8],
    blind_le: &[u8; 32],
    client_nonce: [u8; NN],
    client_ephem_sk_le: &[u8; 32],
    server_xwing_pk: Option<&[u8; XWING_PUBLIC_KEY_LEN]>,
    xwing_eseed: Option<&[u8; 64]>,
) -> Result<OpaqueLoginStart, OpaqueClientError> {
    if password.len() > u16::MAX as usize {
        return Err(OpaqueClientError::PasswordTooLong);
    }
    let blind = Scalar::from_bytes_mod_order(*blind_le);
    let client_ephem_sk = Scalar::from_bytes_mod_order(*client_ephem_sk_le);
    if blind == Scalar::ZERO || client_ephem_sk == Scalar::ZERO {
        return Err(OpaqueClientError::InvalidPoint);
    }

    let pq_ctx = match (server_xwing_pk, xwing_eseed) {
        (Some(pk), Some(eseed)) => {
            let (ct, ss) = xwing_encapsulate_deterministic(pk, eseed)
                .map_err(|_| OpaqueClientError::InvalidXwingPublicKey)?;
            Some(PqContext { ct, ss })
        }
        (Some(pk), None) => {
            let (ct, ss) =
                xwing_encapsulate(pk).map_err(|_| OpaqueClientError::InvalidXwingPublicKey)?;
            Some(PqContext { ct, ss })
        }
        _ => None,
    };

    Ok(build_login_start(
        password,
        blind,
        client_nonce,
        client_ephem_sk,
        pq_ctx,
    ))
}

fn build_login_start(
    password: &[u8],
    blind: Scalar,
    client_nonce: [u8; NN],
    client_ephem_sk: Scalar,
    pq_ctx: Option<PqContext>,
) -> OpaqueLoginStart {
    let pt = hash_to_group(password);
    let blinded = (pt * blind).compress().to_bytes();
    let client_ephem_pk = (RISTRETTO_BASEPOINT_POINT * client_ephem_sk)
        .compress()
        .to_bytes();

    let mut ke1 = [0u8; OPAQUE_KE1_LEN];
    ke1[0..NOE].copy_from_slice(&blinded);
    ke1[NOE..NOE + NN].copy_from_slice(&client_nonce);
    ke1[NOE + NN..OPAQUE_KE1_LEN].copy_from_slice(&client_ephem_pk);

    let pq_ct = pq_ctx.as_ref().map(|pq| pq.ct);
    OpaqueLoginStart {
        state: OpaqueLoginState {
            password: Zeroizing::new(password.to_vec()),
            blind,
            client_ephem_sk,
            ke1,
            pq_ctx,
        },
        ke1,
        pq_ct,
    }
}

pub fn opaque_login_finish(
    state: &OpaqueLoginState,
    ke2: &[u8],
) -> Result<OpaqueLoginFinished, OpaqueClientError> {
    if ke2.len() != OPAQUE_KE2_LEN {
        return Err(OpaqueClientError::InvalidKe2Length);
    }

    let evaluated_bytes = &ke2[0..NOE];
    let masking_nonce = &ke2[NOE..NOE + NN];
    let masked_response = &ke2[NOE + NN..NOE + NN + N_MASKED_RESPONSE];
    let server_nonce = &ke2[NOE + NN + N_MASKED_RESPONSE..NOE + NN + N_MASKED_RESPONSE + NN];
    let server_ephem_pk =
        &ke2[NOE + NN + N_MASKED_RESPONSE + NN..NOE + NN + N_MASKED_RESPONSE + NN + NPK];
    let server_mac = &ke2[OPAQUE_KE2_LEN - NH..OPAQUE_KE2_LEN];

    let evaluated_pt = decode_nonzero_point(evaluated_bytes)?;
    let server_ephem_pt = decode_nonzero_point(server_ephem_pk)?;

    let mut oprf_output =
        Zeroizing::new(finalize_oprf(&state.password, &state.blind, &evaluated_pt));
    let randomized_pwd = derive_randomized_pwd(&oprf_output)?;
    zeroize_with_fence(&mut *oprf_output);

    let masking_key_vec = hkdf_expand_sha512(&randomized_pwd, b"MaskingKey", NH);
    let mut masking_key: Zeroizing<[u8; NH]> =
        Zeroizing::new(masking_key_vec.try_into().expect("64 bytes"));

    let mut pad_info = Vec::with_capacity(NN + 21);
    pad_info.extend_from_slice(masking_nonce);
    pad_info.extend_from_slice(b"CredentialResponsePad");
    let mut pad = Zeroizing::new(hkdf_expand_sha512(
        &masking_key,
        &pad_info,
        N_MASKED_RESPONSE,
    ));
    zeroize_with_fence(&mut *masking_key);

    let mut unmasked = Zeroizing::new([0u8; N_MASKED_RESPONSE]);
    for i in 0..N_MASKED_RESPONSE {
        unmasked[i] = masked_response[i] ^ pad[i];
    }
    zeroize_with_fence(&mut *pad);

    let server_pk: [u8; NPK] = unmasked[0..NPK].try_into().expect("32 bytes");
    let envelope_nonce = &unmasked[NPK..NPK + NN];
    let auth_tag = &unmasked[NPK + NN..NPK + N_ENVELOPE];

    let mut auth_info = Vec::with_capacity(NN + 7);
    auth_info.extend_from_slice(envelope_nonce);
    auth_info.extend_from_slice(b"AuthKey");
    let auth_key = Zeroizing::new(hkdf_expand_sha512(&randomized_pwd, &auth_info, NH));

    let mut export_info = Vec::with_capacity(NN + 9);
    export_info.extend_from_slice(envelope_nonce);
    export_info.extend_from_slice(b"ExportKey");
    let export_key_vec = Zeroizing::new(hkdf_expand_sha512(&randomized_pwd, &export_info, NH));
    let mut export_key: Zeroizing<[u8; NH]> = Zeroizing::new([0u8; NH]);
    export_key.copy_from_slice(&export_key_vec);

    let mut priv_info = Vec::with_capacity(NN + 10);
    priv_info.extend_from_slice(envelope_nonce);
    priv_info.extend_from_slice(b"PrivateKey");
    let mut seed = Zeroizing::new(hkdf_expand_sha512(&randomized_pwd, &priv_info, 32));

    let (mut client_sk, client_pk) = derive_key_pair(&seed, b"OPAQUE-DeriveAuthKeyPair")?;
    zeroize_with_fence(&mut *seed);

    let creds = cleartext_credentials(&server_pk, &client_pk);
    let mut tag_input = Vec::with_capacity(NN + creds.len());
    tag_input.extend_from_slice(envelope_nonce);
    tag_input.extend_from_slice(&creds);
    let expected_tag = hmac_sha512(&auth_key, &tag_input);
    let tag_ok = bool::from(auth_tag.ct_eq(&expected_tag));
    zeroize_with_fence(&mut *unmasked);
    if !tag_ok {
        client_sk.zeroize();
        return Err(OpaqueClientError::InvalidCredentials);
    }

    let server_pk_pt = match decode_nonzero_point(&server_pk) {
        Ok(pt) => pt,
        Err(err) => {
            client_sk.zeroize();
            return Err(err);
        }
    };

    let mut dh1 = Zeroizing::new(
        (server_ephem_pt * state.client_ephem_sk)
            .compress()
            .to_bytes(),
    );
    let mut dh2 = Zeroizing::new((server_pk_pt * state.client_ephem_sk).compress().to_bytes());
    let mut dh3 = Zeroizing::new((server_ephem_pt * client_sk).compress().to_bytes());
    client_sk.zeroize();

    let mut ikm = Zeroizing::new(Vec::with_capacity(
        96 + if state.pq_ctx.is_some() {
            XWING_SHARED_SECRET_LEN
        } else {
            0
        },
    ));
    ikm.extend_from_slice(&*dh1);
    ikm.extend_from_slice(&*dh2);
    ikm.extend_from_slice(&*dh3);
    zeroize_with_fence(&mut *dh1);
    zeroize_with_fence(&mut *dh2);
    zeroize_with_fence(&mut *dh3);
    if let Some(pq) = state.pq_ctx.as_ref() {
        ikm.extend_from_slice(&*pq.ss);
    }

    let credential_response = &ke2[0..NOE + NN + N_MASKED_RESPONSE];
    let mut preamble = Vec::with_capacity(
        7 + 2
            + OPAQUE_CONTEXT.len()
            + 2
            + NPK
            + OPAQUE_KE1_LEN
            + 2
            + OPAQUE_SERVER_IDENTITY.len()
            + credential_response.len()
            + NN
            + NPK
            + NH,
    );
    preamble.extend_from_slice(b"RFCXXXX");
    push_i2osp2(&mut preamble, OPAQUE_CONTEXT);
    push_i2osp2(&mut preamble, &client_pk);
    preamble.extend_from_slice(&state.ke1);
    push_i2osp2(&mut preamble, OPAQUE_SERVER_IDENTITY);
    preamble.extend_from_slice(credential_response);
    preamble.extend_from_slice(server_nonce);
    preamble.extend_from_slice(server_ephem_pk);
    if let Some(pq) = state.pq_ctx.as_ref() {
        let mut h = Sha512::new();
        h.update(PQ_PREAMBLE_DOMAIN);
        h.update(pq.ct);
        let pq_binding: [u8; NH] = h.finalize().into();
        preamble.extend_from_slice(&pq_binding);
    }

    let transcript2: [u8; NH] = Sha512::digest(&preamble).into();
    let mut prk = Zeroizing::new(hkdf_extract_sha512(&[], &ikm));
    let hs_vec = Zeroizing::new(hkdf_expand_label(
        &prk,
        b"HandshakeSecret",
        &transcript2,
        NH,
    ));
    let mut handshake_secret: Zeroizing<[u8; NH]> = Zeroizing::new([0u8; NH]);
    handshake_secret.copy_from_slice(&hs_vec);
    let sk_vec = Zeroizing::new(hkdf_expand_label(&prk, b"SessionKey", &transcript2, NH));
    let mut session_key: Zeroizing<[u8; NH]> = Zeroizing::new([0u8; NH]);
    session_key.copy_from_slice(&sk_vec);
    zeroize_with_fence(&mut *prk);

    let km2 = Zeroizing::new(hkdf_expand_label(&handshake_secret, b"ServerMAC", &[], NH));
    let km3 = Zeroizing::new(hkdf_expand_label(&handshake_secret, b"ClientMAC", &[], NH));
    zeroize_with_fence(&mut *handshake_secret);

    let expected_server_mac = hmac_sha512(&km2, &transcript2);
    if !bool::from(server_mac.ct_eq(&expected_server_mac)) {
        return Err(OpaqueClientError::InvalidServerProof);
    }

    let mut t3_hasher = Sha512::new();
    t3_hasher.update(&preamble);
    t3_hasher.update(server_mac);
    let transcript3: [u8; NH] = t3_hasher.finalize().into();
    let client_mac = hmac_sha512(&km3, &transcript3);

    let kek = opaque_kek_from_export_key(&export_key);

    Ok(OpaqueLoginFinished {
        ke3: client_mac,
        session_key: *session_key,
        export_key: *export_key,
        kek,
        pq_ake: state.pq_ctx.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use data_encoding::{BASE64, HEXLOWER};

    use super::*;

    fn hex32_be_to_le(hex_be: &str) -> [u8; 32] {
        let mut bytes = HEXLOWER.decode(hex_be.as_bytes()).unwrap();
        bytes.reverse();
        bytes.try_into().unwrap()
    }

    #[test]
    fn pq_opaque_matches_golden_vector() {
        let password = b"opaque-golden-vector-password";
        let blind_le =
            hex32_be_to_le("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        let client_nonce = [0x33u8; 32];
        let client_ephem_sk_le =
            hex32_be_to_le("0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020101");
        let xwing_eseed = [0x99u8; 64];

        let server_xwing_pk: [u8; XWING_PUBLIC_KEY_LEN] = BASE64
            .decode(
                b"Qky4mGNkcmmgKxFecDbDKkDHhGMJTaROYXSeA5o/6vewo4PNf2E0KVFymOtn8KNrFbIyEIyyJbi3uyI7lNk366YZCrfBwygcqENZh6tj/QiBS0qXnDOZdzGuSktXMhiqZ+c/UzZPgCe0OHQucCWo5zvAKddyKqqoutrLnSCH7dN51aIy9fUpX1oVrUh16Op/evQmszl8F6KXUadv5lxu9hEzenHMUyZN62CJ4pcF/aVJPvg0mjbO3KOajdKvvqtW8KwK7uSQngx3e8KRN5VB2xHDhIA9veq/qEQwVXtb51IZo+NPV2Gpy5fM4/S635WXFWtTOySy3wMxXtxROgQy5rxhalJwJ7pWEMLDR+ueYgMZ2Qg7csNSaOkqAUifY3Arg1q5cxgpfZMU8yvPaHWP4KCZXAC8NNjD4Ft53/xaTjW5Blln6AdNZfcRkvZ1rvlMszcpvBJLsLe22XqyC3ZBENIEfiCQnSaQ1LRuVyEUP9CgucYFe/WHp8GPa9GA0VxLGAp7aQi7gjwQENQQgZU2ALukKWmyVtMUuXhEd5vK58F2R1XDoCpFniaKslcPP/kwz+LEXaw1eyQ3WxgTYJAATqKZ79fDwWZ44oi2D0ey+KJYvJGcPxET8QREhSIGOCx5LcE14isKo2p848UQA2yrXRpty1pKmaHE/cupM1FfptVnY0Ck3nK+XxhUEdl1lBhvdjhSn/Fo/Mu1t0VhpJB8LYI9XAszhOXFuaik/NRFhxkorYYrlOtgdjsJn2kCJKoTstoydsQ7iro5PAWZ3nOmJBI+tAda8bOR2KA2O0uDNcWuitEfc6ZB14aOm0eRYWF9CKRR43AiStGth4uHyPgDrmUkb3TMQPhkbJk4jGRTxRDHF+i6IDSdl+i/idlyZUeUwSIYZ1wd9hGqXAsK7oUDkYlzTxBClUys6RjGamM/8lFRQgNlewdvcfrM+taFugZy6wcq3HczVgllYQOEYQWwcKCr8hIJdDcVyoAk0VWUCWSqgQM9Isq3qkO/YmaOvaWKMgzJIEwuiIurspednqat79NkeyRDq0qQnYsOoYuD46x8ZLFUzZLLxgNHtSyPe0dmBhS1l9O6qlzA8KuCxOIYSVxYIMiEIYq7GFCI6eMvQkBRkSV70IJuNGp30ykHWGmgTOYgedbIy0w8aVQ7gTC+X+W7opTB1llG0spp4hNH+vdIDitaTOtI8SCEFkSuNAM4n7OoSVfFBTzEjOGqGbGoHXmSdtFgnHFMICFrpCbKLkwZmpl3N9GuLKU7DktjqsOy1LWkSyiy26JRSMOVbFMYhyGH7CCE0ka5mboJdZBdStNOoTyWv1GDDLjGU4e3WUpIR5Rkr3UazezNXOywcspxiGTIwxGfWXA9UkRp/FaQDdnDMRI7L9GdZGSU9tWu/vQGgwuEc+Vj84RdBfnPyIRrBWOT2ZmzGvI08lccTuUcdZhsRdBYGXpe/3SUyXcWaweoZUJ5CNWplVkPPdHESbosO/IXnSG8WIkd5hjMKhQOrmgGlxBWiQOT0DujMDq4IDc+c8y0F+Gk25f77Htr54XCNz9c03YxKLrLcyzIlsEeZ6wKvwdqQKgLs05IXDsIJqAUyxVPmEVI31bOm6RqyxgmQA==",
            )
            .unwrap()
            .try_into()
            .unwrap();

        let expected_pq_ct_b64 = "ZANflj0qHYJZuDX5zmA4eNtdIjpwrEFfoCH+P8my9Uf+2uNN8av2nIC7HcmlTjhstbWVEXCFih+mSeuOkMdZtj5xqEWVmaLT6bbEpCuMvYVQfHu9KTyNkcSoij26l47HZsqvmo7w+bAyx87SDglU6JCVdExZqHDHCvSnbBbn9TjyZ4iBtNOUKrjrsFjKiLPxQD2/nifb2WFbFNMuEv0ozEVcal1dwi6SuLFLo54rsX005HWET6ffW0JAeOstfDiq78a7ite4M8i34kgjU9mddzT/vvOSQFvC3SuvSdCUhJ+fccqu8nebl1sEQuOWSiYFL77RTUhQPKGWd9JmqHVp/qquLj31Gpu9/D+M4v/1V91PU93gXQMKOA07E+CUsDEKoAUSYpaDwnXAShYF7ZarnVNeG3dPQ8E3v4XHmu/gNJ55wzjz2gZN2hHiMonAJ9Avf5LktgkavFzCeWOA7H4C4+toRK4oWB3XN7oZZCH/ySjLX1rxuppmCUiBtUYkKX6S0DFrdcFPKR2Ey0Sg/6mgiql/8j2cl9/H+YEkYsGZliIGvJAyL0ih+CqzqCWZFaXzd6CG3lUE7phw63LXj5vSnYTXWFbZoRyJlnqmsgvOpnxRR4jBUWk52wD7DfVf6Q3cdZxipOLqiQmtwEtpqR5UICL3B7K6O4vDPvvqfaj0O0Fv9lQ1EUMCI6lt+rMkvF/dMG4vpQdkVK1dmDokl10Kw0SJB7Ti94uH3X8UEWMYez0ekvkAJWf0pVuWOV1eIXK4pfAZaxiU1m+T7/tWMYPugVQrUirQUVxHPcRhLJNAVVbEskFDLgZZr1UKxLrBppeyM/vtrJnoabnympmaoXyfOf3hazqZ/HpjS47X9EpFyVMXRGj/RL3U4ZtVZuHgbgfTYERtVz5KpF89RTmfQYP2N6e+JBdYgxNBk1cELNCMNW8n/oZbptBcx/wj4KXcz6xpTC6v9uEIzpvRuqWN63xhyNmlRZB1BhmAN3PTXZq//txq0gubyg6BvsdDVyA20EBJJUfQUa2UvVcpD9vei59SyLUly+1nS6OhyVWq77xmQ0xLFsseGJDPvy4+3SSjt8n0SFw0MC7KkunKui8nzHwwi2IBklUKcYvvKJ7tqKn+SEFjMS/1FiIjX5qjyt17k+bEr0Y68sFonylQgOEIfpKLGgKZ8LCt+4E5/C9tmxW/xi5VkUfjZWs/Er9XargJ67MNv1HEBV5W0N1XefP63a8RoHr6y6M+SJLS7tn7jg8nWndY1Y3FHcMSRofr5v+q+0TNXFpPa/9e1eJg6p33j6CvuhrjIhrEJt34AgXey6Z5xwXpu9ngzHLhoRkwp4NTFM+Q8loWxXiD48p4jPjwCajlbxs8UMxJbXeJbdsRreXSpmyNNa5CM+X6KcWsONGsR1VzhvZStUc1aLjEqa75OvsZvz3Imxlhfq5sjC5sjl2P9Ta6GTg2z/H06GbBOXFdMGQI0mp2921jijmvwQAQhNJUEQ==";
        let expected_ke1_b64 = "IBQjIxLeuRg7zmNjnQH68tK70lbyLS8TBiSOCrZ+Oz8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMxRLOTg9rdZrFs/Nk0DJZ87K+MvBqMFSDb2ziuK9Z9J0";
        let ke2 = BASE64
            .decode(
                b"3p/aPXkcKw6ZH4HkZCimJ1iuktd7kTA1aJkfMlORiABVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVYyDdHKGUIbQdB7FCZasVGTU/ekoondcPaFcyPX+okib6KKhTPPtHRVKhip99+8UsDIZOSn7tSVTbc7fNMoUH9Pn4fD9uE8Ki0YOcZcv7RK8i03DvtkeuHKppafQ7BOJ1ZRHjicph/iJ02jOcJBtQgZRj/1sg6PtCp0X8iLbtPRsREREREREREREREREREREREREREREREREREREREREREQe+gmACsS2JYwBzq2GL1r4Y/oCfSyzirFf/0Hk1+zMYm2fRN29wO/2vIaRDgDyujQQF3uWeP5/EkxEgxEazqnqoqh3D/bRcr+xClHwGrrfz4q5kzuvzTB3a2TS2/3rgNE=",
            )
            .unwrap();
        let expected_ke3_b64 = "AOR+gRdEVje4IEolIDuAos8rnqpW38Pyf04l8w4rPN6VVUQoBC6EKLvo3+6MzrADML54y6DjCSP0CT4SGyGWZg==";
        let expected_session_key_hex = "476d0a04a17cf19b562a9fbe7f009bfaab2d7432ef4a88ba9cdf1f418b338bd3f2069b5aabd8dcd1dadf259b45996cfd45dc450a026a82df66380028dd79a19c";
        let expected_export_key_hex = "a1657fe8f1dcf57df7d67da986d1aad1d7448bdfe326609971d87eb9eabc77766f116abdfae7bf3448d6ee0dee456402275af848a56c5c8f29daf17d0801cf1e";
        let expected_kek_hex = "3f8c6d702948dd35ff1f0505cd27a2fe4962ccb6037845add2243288fb7672c2";

        let started = opaque_login_start_deterministic(
            password,
            &blind_le,
            client_nonce,
            &client_ephem_sk_le,
            Some(&server_xwing_pk),
            Some(&xwing_eseed),
        )
        .unwrap();
        assert_eq!(BASE64.encode(&started.ke1), expected_ke1_b64);
        assert_eq!(BASE64.encode(&started.pq_ct.unwrap()), expected_pq_ct_b64);

        let finished = opaque_login_finish(&started.state, &ke2).unwrap();
        assert_eq!(BASE64.encode(&finished.ke3), expected_ke3_b64);
        assert_eq!(
            HEXLOWER.encode(&finished.session_key),
            expected_session_key_hex
        );
        assert_eq!(
            HEXLOWER.encode(&finished.export_key),
            expected_export_key_hex
        );
        assert_eq!(HEXLOWER.encode(&finished.kek), expected_kek_hex);
        assert!(finished.pq_ake);

        let classical = opaque_login_start_deterministic(
            password,
            &blind_le,
            client_nonce,
            &client_ephem_sk_le,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            opaque_login_finish(&classical.state, &ke2).unwrap_err(),
            OpaqueClientError::InvalidServerProof
        );
    }

    #[test]
    fn wrong_password_always_returns_invalid_credentials_never_invalid_point() {
        let blind_le =
            hex32_be_to_le("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        let client_nonce = [0x33u8; 32];
        let client_ephem_sk_le =
            hex32_be_to_le("0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020101");
        let ke2 = BASE64
            .decode(
                b"3p/aPXkcKw6ZH4HkZCimJ1iuktd7kTA1aJkfMlORiABVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVYyDdHKGUIbQdB7FCZasVGTU/ekoondcPaFcyPX+okib6KKhTPPtHRVKhip99+8UsDIZOSn7tSVTbc7fNMoUH9Pn4fD9uE8Ki0YOcZcv7RK8i03DvtkeuHKppafQ7BOJ1ZRHjicph/iJ02jOcJBtQgZRj/1sg6PtCp0X8iLbtPRsREREREREREREREREREREREREREREREREREREREREREQe+gmACsS2JYwBzq2GL1r4Y/oCfSyzirFf/0Hk1+zMYm2fRN29wO/2vIaRDgDyujQQF3uWeP5/EkxEgxEazqnqoqh3D/bRcr+xClHwGrrfz4q5kzuvzTB3a2TS2/3rgNE=",
            )
            .unwrap();

        for i in 0..32u32 {
            let wrong_pw = alloc::format!("wrong-password-candidate-{i}");
            let started = opaque_login_start_deterministic(
                wrong_pw.as_bytes(),
                &blind_le,
                client_nonce,
                &client_ephem_sk_le,
                None,
                None,
            )
            .unwrap();
            let err = opaque_login_finish(&started.state, &ke2).unwrap_err();
            assert_eq!(
                err,
                OpaqueClientError::InvalidCredentials,
                "wrong password #{i} must fail with InvalidCredentials (RFC 9807 §4.1.2), not {err:?}"
            );
        }
    }
}
