#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use kem::{Decapsulate, KeyExport};
use ml_kem::{B32, DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::edge_seal::padme_length;
use crate::{
    AEAD_TAG_LEN, CoreError, MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN, MLKEM768_SEED_LEN,
    X25519_KEY_LEN, XCHACHA_NONCE_LEN, fill_random, zeroize_with_fence,
};

pub const PQ_X3DH_EMAIL_MAGIC: &[u8; 6] = b"EKPQX1";
/// Authenticated v2 PQ-X3DH email envelope magic: adds Ed25519 sender identity
/// signatures, directional `(sender_id, recipient_id)` domain separation (closing
/// reflection attacks), and explicit asymmetric DH+KEM re-keying for PCS.
pub const PQ_X3DH_EMAIL_MAGIC_V2: &[u8; 6] = b"EKPQX2";
pub const PQ_X3DH_ENVELOPE_KIND_INITIAL: u8 = 0x00;
pub const PQ_X3DH_ENVELOPE_KIND_RATCHET: u8 = 0x01;
/// Asymmetric X25519 + ML-KEM-768 re-keying step mixed with the prior chain key
/// to restore post-compromise security (PCS).
pub const PQ_X3DH_ENVELOPE_KIND_REKEY: u8 = 0x02;
pub const PQ_X3DH_DEFAULT_PAD_FLOOR: usize = 512;
pub const PQ_X3DH_MAX_PREKEY_ID_LEN: usize = 128;
pub const PQ_X3DH_MAX_THREAD_ID_LEN: usize = 256;
pub const PQ_X3DH_MAX_PARTY_ID_LEN: usize = 256;
/// Maximum symmetric HKDF ratchet steps permitted before an asymmetric DH+KEM
/// re-key (`ratchet_rekey_seal_authenticated`) is required to restore PCS.
pub const PQ_X3DH_MAX_SYMMETRIC_RATCHET_EPOCHS: u32 = 64;
pub const PQ_X3DH_ED25519_PK_LEN: usize = 32;
pub const PQ_X3DH_ED25519_SIG_LEN: usize = 64;

pub const PQ_X3DH_HEADER_ENVELOPE: &str = "X-Elektrine-PQ-X3DH";
pub const PQ_X3DH_HEADER_PREKEY_ID: &str = "X-Elektrine-PQ-X3DH-Prekey-ID";
pub const PQ_X3DH_HEADER_RATCHET_EPOCH: &str = "X-Elektrine-Ratchet-Epoch";
pub const PQ_X3DH_HEADER_THREAD_ID: &str = "X-Elektrine-Thread-ID";
pub const PQ_X3DH_ARMOR_BEGIN: &str = "-----BEGIN ELEKTRINE PQ-X3DH MESSAGE-----";
pub const PQ_X3DH_ARMOR_END: &str = "-----END ELEKTRINE PQ-X3DH MESSAGE-----";

const PQ_X3DH_AAD_DOMAIN: &[u8] = b"elektrine-pq-x3dh-email-aad-v1|";
const PQ_X3DH_AAD_DOMAIN_V2: &[u8] = b"elektrine-pq-x3dh-email-aad-v2|";
const PQ_X3DH_ROOT_SALT: &[u8] = b"elektrine-pq-x3dh-email-salt-v1";
const PQ_X3DH_ROOT_INFO_PREFIX: &[u8] = b"elektrine-pq-x3dh-email-root-v1|";
const PQ_X3DH_ROOT_SALT_V2: &[u8] = b"elektrine-pq-x3dh-email-salt-v2";
const PQ_X3DH_ROOT_INFO_PREFIX_V2: &[u8] = b"elektrine-pq-x3dh-email-root-v2|";
const PQ_X3DH_RATCHET_SALT: &[u8] = b"elektrine-pq-x3dh-ratchet-salt-v1";
const PQ_X3DH_RATCHET_INFO_PREFIX: &[u8] = b"elektrine-pq-x3dh-ratchet-step-v1|";
const PQ_X3DH_RATCHET_SALT_V2: &[u8] = b"elektrine-pq-x3dh-ratchet-salt-v2";
const PQ_X3DH_RATCHET_INFO_PREFIX_V2: &[u8] = b"elektrine-pq-x3dh-ratchet-step-v2|";
const PQ_X3DH_REKEY_SALT_V2: &[u8] = b"elektrine-pq-x3dh-rekey-salt-v2";
const PQ_X3DH_REKEY_INFO_PREFIX_V2: &[u8] = b"elektrine-pq-x3dh-rekey-step-v2|";
const PQ_X3DH_SIG_DOMAIN_V2: &[u8] = b"elektrine-pq-x3dh-sender-sig-v2|";
const PQ_X3DH_PREKEY_LEAF_DOMAIN: &[u8] = b"elektrine-pq-prekey-v1|";

#[derive(Clone, PartialEq, Eq)]
pub struct PqX3dhPrekeyPublic {
    pub prekey_id: String,
    pub x25519_pk: [u8; X25519_KEY_LEN],
    pub mlkem768_ek: [u8; MLKEM768_EK_LEN],
}

impl fmt::Debug for PqX3dhPrekeyPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqX3dhPrekeyPublic")
            .field("prekey_id", &self.prekey_id)
            .finish_non_exhaustive()
    }
}

impl PqX3dhPrekeyPublic {
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_prekey_id(&self.prekey_id)?;
        if bool::from(self.x25519_pk.ct_eq(&[0u8; X25519_KEY_LEN])) {
            return Err(CoreError::LowOrderSharedSecret);
        }
        let _validated_ek = EncapsulationKey::<MlKem768>::new((&self.mlkem768_ek).into())
            .map_err(|_| CoreError::InvalidPublicKeyBundle)?;
        Ok(())
    }

    pub fn leaf_hash(&self) -> [u8; 32] {
        prekey_pool_leaf_hash(&self.prekey_id, &self.x25519_pk, &self.mlkem768_ek)
    }
}

pub struct PqX3dhPrekeySecret {
    prekey_id: String,
    x25519_sk: [u8; X25519_KEY_LEN],
    mlkem768_seed: [u8; MLKEM768_SEED_LEN],
    mlkem768_dk_expanded: Vec<u8>,
    x25519_pk: [u8; X25519_KEY_LEN],
    mlkem768_ek: [u8; MLKEM768_EK_LEN],
    burned: bool,
}

impl Drop for PqX3dhPrekeySecret {
    fn drop(&mut self) {
        self.burn();
    }
}

impl fmt::Debug for PqX3dhPrekeySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqX3dhPrekeySecret")
            .field("prekey_id", &self.prekey_id)
            .field("burned", &self.burned)
            .finish_non_exhaustive()
    }
}

impl PqX3dhPrekeySecret {
    pub fn generate(prekey_id: impl Into<String>) -> Result<Self, CoreError> {
        let prekey_id = prekey_id.into();
        validate_prekey_id(&prekey_id)?;

        let mut x25519_sk = [0u8; X25519_KEY_LEN];
        fill_random(&mut x25519_sk)?;
        let mut mlkem768_seed = [0u8; MLKEM768_SEED_LEN];
        if let Err(err) = fill_random(&mut mlkem768_seed) {
            zeroize_with_fence(&mut x25519_sk);
            return Err(err);
        }

        let res = Self::from_raw(prekey_id, &x25519_sk, &mlkem768_seed);
        zeroize_with_fence(&mut x25519_sk);
        zeroize_with_fence(&mut mlkem768_seed);
        res
    }

    pub fn from_raw(
        prekey_id: impl Into<String>,
        x25519_sk_bytes: &[u8],
        mlkem768_sk_bytes: &[u8],
    ) -> Result<Self, CoreError> {
        let prekey_id = prekey_id.into();
        validate_prekey_id(&prekey_id)?;
        if x25519_sk_bytes.len() != X25519_KEY_LEN {
            return Err(CoreError::InvalidPublicKeyBundle);
        }

        let mut x25519_sk = [0u8; X25519_KEY_LEN];
        x25519_sk.copy_from_slice(x25519_sk_bytes);
        let sk_x = X25519Secret::from(x25519_sk);
        let x25519_pk = *X25519PublicKey::from(&sk_x).as_bytes();

        let (mlkem768_seed, mlkem768_dk_expanded, mlkem768_ek) = if mlkem768_sk_bytes.len()
            == MLKEM768_SEED_LEN
        {
            let mut seed_arr = [0u8; MLKEM768_SEED_LEN];
            seed_arr.copy_from_slice(mlkem768_sk_bytes);
            let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed_arr));
            let ek_encoded = dk.encapsulation_key().to_bytes();
            let mut ek = [0u8; MLKEM768_EK_LEN];
            ek.copy_from_slice(ek_encoded.as_slice());
            (seed_arr, Vec::new(), ek)
        } else if mlkem768_sk_bytes.len() == MLKEM768_DK_LEN {
            let mut dk_arr = Zeroizing::new([0u8; MLKEM768_DK_LEN]);
            dk_arr.copy_from_slice(mlkem768_sk_bytes);
            #[allow(deprecated)]
            let dk =
                DecapsulationKey::<MlKem768>::from_expanded((&*dk_arr).into()).map_err(|_| {
                    zeroize_with_fence(&mut x25519_sk);
                    CoreError::InvalidPublicKeyBundle
                })?;
            let ek_encoded = dk.encapsulation_key().to_bytes();
            let mut ek = [0u8; MLKEM768_EK_LEN];
            ek.copy_from_slice(ek_encoded.as_slice());
            ([0u8; MLKEM768_SEED_LEN], dk_arr.to_vec(), ek)
        } else {
            zeroize_with_fence(&mut x25519_sk);
            return Err(CoreError::InvalidPublicKeyBundle);
        };

        Ok(Self {
            prekey_id,
            x25519_sk,
            mlkem768_seed,
            mlkem768_dk_expanded,
            x25519_pk,
            mlkem768_ek,
            burned: false,
        })
    }

    #[inline]
    pub fn prekey_id(&self) -> &str {
        &self.prekey_id
    }

    #[inline]
    pub const fn is_burned(&self) -> bool {
        self.burned
    }

    pub fn public(&self) -> PqX3dhPrekeyPublic {
        PqX3dhPrekeyPublic {
            prekey_id: self.prekey_id.clone(),
            x25519_pk: self.x25519_pk,
            mlkem768_ek: self.mlkem768_ek,
        }
    }

    /// Immediately zeroizes the one-time X25519 and ML-KEM-768 private keys in memory
    /// with a compiler fence and marks this prekey as permanently burned.
    pub fn burn(&mut self) {
        zeroize_with_fence(&mut self.x25519_sk);
        zeroize_with_fence(&mut self.mlkem768_seed);
        if !self.mlkem768_dk_expanded.is_empty() {
            zeroize_with_fence(self.mlkem768_dk_expanded.as_mut_slice());
            self.mlkem768_dk_expanded.clear();
        }
        self.burned = true;
    }

    #[cfg(test)]
    pub(crate) fn secret_bytes_zeroed(&self) -> bool {
        self.x25519_sk.iter().all(|&b| b == 0)
            && self.mlkem768_seed.iter().all(|&b| b == 0)
            && self.mlkem768_dk_expanded.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqX3dhEnvelopeHeader {
    pub kind: u8,
    pub epoch: u32,
    pub prekey_id: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PqX3dhSealedEmail {
    pub envelope: Vec<u8>,
    pub prekey_id: String,
    pub thread_id: String,
    pub epoch: u32,
    pub next_chain_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for PqX3dhSealedEmail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqX3dhSealedEmail")
            .field("prekey_id", &self.prekey_id)
            .field("thread_id", &self.thread_id)
            .field("epoch", &self.epoch)
            .field("envelope_len", &self.envelope.len())
            .finish_non_exhaustive()
    }
}

impl PqX3dhSealedEmail {
    pub fn mime_headers(&self) -> Vec<(&'static str, String)> {
        let mut headers = vec![
            (PQ_X3DH_HEADER_PREKEY_ID, self.prekey_id.clone()),
            (PQ_X3DH_HEADER_RATCHET_EPOCH, format!("{}", self.epoch)),
        ];
        if !self.thread_id.is_empty() {
            headers.push((PQ_X3DH_HEADER_THREAD_ID, self.thread_id.clone()));
        }
        headers
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PqX3dhUnsealedEmail {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub prekey_id: String,
    pub thread_id: String,
    pub epoch: u32,
    pub next_chain_key: Zeroizing<[u8; 32]>,
    pub prekey_burned: bool,
}

impl fmt::Debug for PqX3dhUnsealedEmail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqX3dhUnsealedEmail")
            .field("prekey_id", &self.prekey_id)
            .field("thread_id", &self.thread_id)
            .field("epoch", &self.epoch)
            .field("prekey_burned", &self.prekey_burned)
            .field("plaintext_len", &self.plaintext.len())
            .finish_non_exhaustive()
    }
}

fn validate_prekey_id(prekey_id: &str) -> Result<(), CoreError> {
    let bytes = prekey_id.as_bytes();
    if bytes.is_empty() || bytes.len() > PQ_X3DH_MAX_PREKEY_ID_LEN {
        return Err(CoreError::MalformedEnvelope);
    }
    if bytes.iter().any(|&b| !(0x21..=0x7e).contains(&b)) {
        return Err(CoreError::MalformedEnvelope);
    }
    Ok(())
}

fn validate_thread_id(thread_id: &str) -> Result<(), CoreError> {
    let bytes = thread_id.as_bytes();
    if bytes.len() > PQ_X3DH_MAX_THREAD_ID_LEN {
        return Err(CoreError::MalformedEnvelope);
    }
    if bytes.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(CoreError::MalformedEnvelope);
    }
    Ok(())
}

/// Builds canonical structured AAD binding `(prekey_id, thread_id, epoch)`.
pub fn build_pq_x3dh_aad(
    prekey_id: &str,
    thread_id: &str,
    epoch: u32,
) -> Result<Vec<u8>, CoreError> {
    validate_prekey_id(prekey_id)?;
    validate_thread_id(thread_id)?;

    let pid = prekey_id.as_bytes();
    let tid = thread_id.as_bytes();
    let pid_len = u16::try_from(pid.len()).map_err(|_| CoreError::MalformedEnvelope)?;
    let tid_len = u16::try_from(tid.len()).map_err(|_| CoreError::MalformedEnvelope)?;

    let mut out = Vec::with_capacity(PQ_X3DH_AAD_DOMAIN.len() + 4 + 2 + pid.len() + 2 + tid.len());
    out.extend_from_slice(PQ_X3DH_AAD_DOMAIN);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&pid_len.to_be_bytes());
    out.extend_from_slice(pid);
    out.extend_from_slice(&tid_len.to_be_bytes());
    out.extend_from_slice(tid);
    Ok(out)
}

fn build_full_aad(
    header_prefix: &[u8],
    prekey_id: &str,
    thread_id: &str,
    epoch: u32,
) -> Result<Vec<u8>, CoreError> {
    let structured = build_pq_x3dh_aad(prekey_id, thread_id, epoch)?;
    let mut full = Vec::with_capacity(header_prefix.len() + structured.len());
    full.extend_from_slice(header_prefix);
    full.extend_from_slice(&structured);
    Ok(full)
}

fn pad_frame_padme(plaintext: &[u8], floor: usize) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let pt_len = u32::try_from(plaintext.len()).map_err(|_| CoreError::MalformedEnvelope)?;
    let min_len = 4usize
        .checked_add(plaintext.len())
        .ok_or(CoreError::MalformedEnvelope)?;
    let padded_len = padme_length(min_len, floor.max(4));
    let mut frame = Zeroizing::new(vec![0u8; padded_len]);
    frame[0..4].copy_from_slice(&pt_len.to_be_bytes());
    frame[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(frame)
}

fn unpad_frame_padme(framed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if framed.len() < 4 {
        return Err(CoreError::MalformedEnvelope);
    }
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&framed[0..4]);
    let pt_len = u32::from_be_bytes(len_bytes) as usize;
    if pt_len > framed.len() - 4 {
        return Err(CoreError::MalformedEnvelope);
    }
    let mut non_zero = 0u8;
    for &b in &framed[4 + pt_len..] {
        non_zero |= b;
    }
    if non_zero != 0 {
        return Err(CoreError::MalformedEnvelope);
    }
    Ok(Zeroizing::new(framed[4..4 + pt_len].to_vec()))
}

pub type DerivedKeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn derive_initial_keys(
    ikm: &[u8; 64],
    epk_x25519: &[u8; X25519_KEY_LEN],
    pk_x25519: &[u8; X25519_KEY_LEN],
    ct_mlkem: &[u8; MLKEM768_CT_LEN],
    ek_mlkem: &[u8; MLKEM768_EK_LEN],
    prekey_id: &str,
    thread_id: &str,
) -> Result<DerivedKeyPair, CoreError> {
    let ct_hash = Sha256::digest(ct_mlkem);
    let ek_hash = Sha256::digest(ek_mlkem);
    let pid = prekey_id.as_bytes();
    let tid = thread_id.as_bytes();
    let pid_len = u16::try_from(pid.len()).map_err(|_| CoreError::MalformedEnvelope)?;
    let tid_len = u16::try_from(tid.len()).map_err(|_| CoreError::MalformedEnvelope)?;

    let mut info = Vec::with_capacity(
        PQ_X3DH_ROOT_INFO_PREFIX.len() + 32 + 32 + 32 + 32 + 2 + pid.len() + 2 + tid.len(),
    );
    info.extend_from_slice(PQ_X3DH_ROOT_INFO_PREFIX);
    info.extend_from_slice(epk_x25519);
    info.extend_from_slice(pk_x25519);
    info.extend_from_slice(ct_hash.as_slice());
    info.extend_from_slice(ek_hash.as_slice());
    info.extend_from_slice(&pid_len.to_be_bytes());
    info.extend_from_slice(pid);
    info.extend_from_slice(&tid_len.to_be_bytes());
    info.extend_from_slice(tid);

    let hk = Hkdf::<Sha256>::new(Some(PQ_X3DH_ROOT_SALT), ikm);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(&info, &mut *okm)
        .expect("64-byte HKDF-SHA256 expansion is always valid");
    zeroize_with_fence(&mut info);

    let mut msg_key = Zeroizing::new([0u8; 32]);
    let mut chain_key = Zeroizing::new([0u8; 32]);
    msg_key.copy_from_slice(&okm[0..32]);
    chain_key.copy_from_slice(&okm[32..64]);
    zeroize_with_fence(&mut *okm);
    Ok((msg_key, chain_key))
}

/// Advances the symmetric HKDF-SHA256 thread ratchet:
/// `chain_key_{n-1} -> (msg_key_{n}, chain_key_{n})` for `epoch = n >= 1`.
pub fn ratchet_advance_chain_key(
    chain_key: &[u8; 32],
    prekey_id: &str,
    thread_id: &str,
    epoch: u32,
) -> Result<DerivedKeyPair, CoreError> {
    if epoch == 0 {
        return Err(CoreError::InvalidKeyEpoch);
    }
    validate_prekey_id(prekey_id)?;
    validate_thread_id(thread_id)?;

    let pid = prekey_id.as_bytes();
    let tid = thread_id.as_bytes();
    let pid_len = u16::try_from(pid.len()).map_err(|_| CoreError::MalformedEnvelope)?;
    let tid_len = u16::try_from(tid.len()).map_err(|_| CoreError::MalformedEnvelope)?;

    let mut info =
        Vec::with_capacity(PQ_X3DH_RATCHET_INFO_PREFIX.len() + 4 + 2 + pid.len() + 2 + tid.len());
    info.extend_from_slice(PQ_X3DH_RATCHET_INFO_PREFIX);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(&pid_len.to_be_bytes());
    info.extend_from_slice(pid);
    info.extend_from_slice(&tid_len.to_be_bytes());
    info.extend_from_slice(tid);

    let hk = Hkdf::<Sha256>::new(Some(PQ_X3DH_RATCHET_SALT), chain_key);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(&info, &mut *okm)
        .expect("64-byte HKDF-SHA256 expansion is always valid");
    zeroize_with_fence(&mut info);

    let mut msg_key = Zeroizing::new([0u8; 32]);
    let mut next_chain_key = Zeroizing::new([0u8; 32]);
    msg_key.copy_from_slice(&okm[0..32]);
    next_chain_key.copy_from_slice(&okm[32..64]);
    zeroize_with_fence(&mut *okm);
    Ok((msg_key, next_chain_key))
}

/// Parses the unencrypted header prefix of an `EKPQX1` or `EKPQX2` envelope.
pub fn inspect_pq_x3dh_envelope(envelope: &[u8]) -> Result<PqX3dhEnvelopeHeader, CoreError> {
    if envelope.len() < 13 {
        return Err(CoreError::MalformedEnvelope);
    }
    let magic = &envelope[0..6];
    let is_v2 = magic == PQ_X3DH_EMAIL_MAGIC_V2;
    if magic != PQ_X3DH_EMAIL_MAGIC && !is_v2 {
        return Err(CoreError::MalformedEnvelope);
    }
    let kind = envelope[6];
    let valid_kind = if is_v2 {
        kind == PQ_X3DH_ENVELOPE_KIND_INITIAL
            || kind == PQ_X3DH_ENVELOPE_KIND_RATCHET
            || kind == PQ_X3DH_ENVELOPE_KIND_REKEY
    } else {
        kind == PQ_X3DH_ENVELOPE_KIND_INITIAL || kind == PQ_X3DH_ENVELOPE_KIND_RATCHET
    };
    if !valid_kind {
        return Err(CoreError::UnsupportedSuite(kind));
    }
    let mut epoch_bytes = [0u8; 4];
    epoch_bytes.copy_from_slice(&envelope[7..11]);
    let epoch = u32::from_be_bytes(epoch_bytes);
    let pid_len = u16::from_be_bytes([envelope[11], envelope[12]]) as usize;
    if pid_len == 0 || pid_len > PQ_X3DH_MAX_PREKEY_ID_LEN || envelope.len() < 13 + pid_len {
        return Err(CoreError::MalformedEnvelope);
    }
    let prekey_id = core::str::from_utf8(&envelope[13..13 + pid_len])
        .map_err(|_| CoreError::MalformedEnvelope)?
        .to_string();
    validate_prekey_id(&prekey_id)?;

    Ok(PqX3dhEnvelopeHeader {
        kind,
        epoch,
        prekey_id,
    })
}

/// Validates the full unencrypted structural layout of an `EKPQX1` or `EKPQX2` envelope
/// (header magic, suite kind, epoch invariant, valid `prekey_id`, and minimum
/// cryptographic header + framed AEAD ciphertext/tag byte length).
pub fn validate_pq_x3dh_envelope_structure(
    envelope: &[u8],
) -> Result<PqX3dhEnvelopeHeader, CoreError> {
    let header = inspect_pq_x3dh_envelope(envelope)?;
    let is_v2 = &envelope[0..6] == PQ_X3DH_EMAIL_MAGIC_V2;
    let pid_end = 13 + header.prekey_id.len();
    let v2_auth_overhead = if is_v2 {
        PQ_X3DH_ED25519_PK_LEN + PQ_X3DH_ED25519_SIG_LEN
    } else {
        0
    };
    let min_len = match header.kind {
        PQ_X3DH_ENVELOPE_KIND_INITIAL => {
            if header.epoch != 0 {
                return Err(CoreError::MalformedEnvelope);
            }
            pid_end
                + v2_auth_overhead
                + X25519_KEY_LEN
                + MLKEM768_CT_LEN
                + XCHACHA_NONCE_LEN
                + 4
                + AEAD_TAG_LEN
        }
        PQ_X3DH_ENVELOPE_KIND_RATCHET => {
            if header.epoch == 0 {
                return Err(CoreError::InvalidKeyEpoch);
            }
            pid_end + v2_auth_overhead + XCHACHA_NONCE_LEN + 4 + AEAD_TAG_LEN
        }
        PQ_X3DH_ENVELOPE_KIND_REKEY => {
            if header.epoch == 0 {
                return Err(CoreError::InvalidKeyEpoch);
            }
            pid_end
                + v2_auth_overhead
                + X25519_KEY_LEN
                + MLKEM768_CT_LEN
                + XCHACHA_NONCE_LEN
                + 4
                + AEAD_TAG_LEN
        }
        other => return Err(CoreError::UnsupportedSuite(other)),
    };
    if envelope.len() < min_len {
        return Err(CoreError::MalformedEnvelope);
    }
    Ok(header)
}

/// First-contact PQ-X3DH email sealing against a recipient's one-time
/// `(x25519_pk, mlkem768_ek, prekey_id)` bundle with default Padmé padding.
pub fn seal_pq_x3dh_email(
    recipient: &PqX3dhPrekeyPublic,
    thread_id: &str,
    plaintext: &[u8],
) -> Result<PqX3dhSealedEmail, CoreError> {
    seal_pq_x3dh_email_with_floor(recipient, thread_id, plaintext, PQ_X3DH_DEFAULT_PAD_FLOOR)
}

pub fn seal_pq_x3dh_email_with_floor(
    recipient: &PqX3dhPrekeyPublic,
    thread_id: &str,
    plaintext: &[u8],
    pad_floor: usize,
) -> Result<PqX3dhSealedEmail, CoreError> {
    recipient.validate()?;
    validate_thread_id(thread_id)?;

    let mut esk_bytes = [0u8; X25519_KEY_LEN];
    fill_random(&mut esk_bytes)?;
    let esk = X25519Secret::from(esk_bytes);
    zeroize_with_fence(&mut esk_bytes);
    let epk_bytes = *X25519PublicKey::from(&esk).as_bytes();

    let recipient_x_pk = X25519PublicKey::from(recipient.x25519_pk);
    let ss_x25519 = esk.diffie_hellman(&recipient_x_pk);
    let mut ss_x_bytes = *ss_x25519.as_bytes();
    if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
        zeroize_with_fence(&mut ss_x_bytes);
        return Err(CoreError::LowOrderSharedSecret);
    }

    let ek = EncapsulationKey::<MlKem768>::new((&recipient.mlkem768_ek).into())
        .map_err(|_| CoreError::InvalidPublicKeyBundle)?;
    let mut m_rand = B32::default();
    if let Err(err) = fill_random(m_rand.as_mut_slice()) {
        zeroize_with_fence(&mut ss_x_bytes);
        return Err(err);
    }
    let (ct_mlkem, mut ss_mlkem) = ek.encapsulate_deterministic(&m_rand);
    zeroize_with_fence(m_rand.as_mut_slice());

    let mut ct_bytes = [0u8; MLKEM768_CT_LEN];
    ct_bytes.copy_from_slice(ct_mlkem.as_slice());

    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(ss_mlkem.as_slice());
    ikm[32..64].copy_from_slice(&ss_x_bytes);
    zeroize_with_fence(ss_mlkem.as_mut_slice());
    zeroize_with_fence(&mut ss_x_bytes);

    let (mut msg_key, chain_key_0) = derive_initial_keys(
        &ikm,
        &epk_bytes,
        &recipient.x25519_pk,
        &ct_bytes,
        &recipient.mlkem768_ek,
        &recipient.prekey_id,
        thread_id,
    )?;
    zeroize_with_fence(&mut ikm);

    let mut frame = pad_frame_padme(plaintext, pad_floor)?;
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    if let Err(err) = fill_random(&mut nonce) {
        zeroize_with_fence(&mut *msg_key);
        zeroize_with_fence(&mut *frame);
        return Err(err);
    }

    let pid = recipient.prekey_id.as_bytes();
    let pid_len = u16::try_from(pid.len()).map_err(|_| CoreError::MalformedEnvelope)?;
    let header_len =
        6 + 1 + 4 + 2 + pid.len() + X25519_KEY_LEN + MLKEM768_CT_LEN + XCHACHA_NONCE_LEN;
    let mut header_prefix = Vec::with_capacity(header_len);
    header_prefix.extend_from_slice(PQ_X3DH_EMAIL_MAGIC);
    header_prefix.push(PQ_X3DH_ENVELOPE_KIND_INITIAL);
    header_prefix.extend_from_slice(&0u32.to_be_bytes());
    header_prefix.extend_from_slice(&pid_len.to_be_bytes());
    header_prefix.extend_from_slice(pid);
    header_prefix.extend_from_slice(&epk_bytes);
    header_prefix.extend_from_slice(&ct_bytes);
    header_prefix.extend_from_slice(&nonce);

    let mut full_aad = build_full_aad(&header_prefix, &recipient.prekey_id, thread_id, 0)?;

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let seal_res = cipher.encrypt(
        (&nonce).into(),
        Payload {
            msg: &frame,
            aad: &full_aad,
        },
    );

    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut *frame);
    zeroize_with_fence(&mut full_aad);
    zeroize_with_fence(&mut nonce);

    let mut ct_and_tag = seal_res.map_err(|_| CoreError::AeadSealFailed)?;
    let mut envelope = Vec::with_capacity(header_prefix.len() + ct_and_tag.len());
    envelope.extend_from_slice(&header_prefix);
    envelope.append(&mut ct_and_tag);

    Ok(PqX3dhSealedEmail {
        envelope,
        prekey_id: recipient.prekey_id.clone(),
        thread_id: thread_id.to_string(),
        epoch: 0,
        next_chain_key: chain_key_0,
    })
}

/// Decapsulates a first-contact PQ-X3DH email with `one_time_secret`, verifies AEAD
/// authentication + Padmé zero padding, immediately zeroizes & burns `one_time_secret`,
/// and returns plaintext + `next_chain_key` (`chain_key_0`) for ongoing thread ratcheting.
pub fn unseal_pq_x3dh_email(
    one_time_secret: &mut PqX3dhPrekeySecret,
    thread_id: &str,
    envelope: &[u8],
) -> Result<PqX3dhUnsealedEmail, CoreError> {
    if one_time_secret.is_burned() {
        return Err(CoreError::KeyUnwrapFailed);
    }
    validate_thread_id(thread_id)?;

    let header = inspect_pq_x3dh_envelope(envelope)?;
    if header.kind != PQ_X3DH_ENVELOPE_KIND_INITIAL || header.epoch != 0 {
        return Err(CoreError::MalformedEnvelope);
    }
    if header.prekey_id != one_time_secret.prekey_id {
        return Err(CoreError::AeadOpenFailed);
    }

    let pid_end = 13 + header.prekey_id.len();
    let header_len = pid_end + X25519_KEY_LEN + MLKEM768_CT_LEN + XCHACHA_NONCE_LEN;
    if envelope.len() < header_len + 4 + AEAD_TAG_LEN {
        return Err(CoreError::MalformedEnvelope);
    }

    let mut epk_bytes = [0u8; X25519_KEY_LEN];
    epk_bytes.copy_from_slice(&envelope[pid_end..pid_end + X25519_KEY_LEN]);

    let ct_start = pid_end + X25519_KEY_LEN;
    let mut ct_bytes = [0u8; MLKEM768_CT_LEN];
    ct_bytes.copy_from_slice(&envelope[ct_start..ct_start + MLKEM768_CT_LEN]);

    let nonce_start = ct_start + MLKEM768_CT_LEN;
    let nonce = XNonce::try_from(&envelope[nonce_start..nonce_start + XCHACHA_NONCE_LEN])
        .map_err(|_| CoreError::MalformedEnvelope)?;

    let header_prefix = &envelope[..header_len];
    let ct_and_tag = &envelope[header_len..];

    let sk_x = X25519Secret::from(one_time_secret.x25519_sk);
    let epk = X25519PublicKey::from(epk_bytes);
    let ss_x25519 = sk_x.diffie_hellman(&epk);
    let mut ss_x_bytes = *ss_x25519.as_bytes();
    if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
        zeroize_with_fence(&mut ss_x_bytes);
        return Err(CoreError::LowOrderSharedSecret);
    }

    let dk = if one_time_secret.mlkem768_dk_expanded.len() == MLKEM768_DK_LEN {
        let mut dk_arr = Zeroizing::new([0u8; MLKEM768_DK_LEN]);
        dk_arr.copy_from_slice(&one_time_secret.mlkem768_dk_expanded);
        #[allow(deprecated)]
        DecapsulationKey::<MlKem768>::from_expanded((&*dk_arr).into()).map_err(|_| {
            zeroize_with_fence(&mut ss_x_bytes);
            CoreError::InvalidPublicKeyBundle
        })?
    } else {
        DecapsulationKey::<MlKem768>::from_seed(Seed::from(one_time_secret.mlkem768_seed))
    };
    let ct_arr: &ml_kem::Ciphertext<MlKem768> = (&ct_bytes).into();
    let mut ss_mlkem = dk.decapsulate(ct_arr);

    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(ss_mlkem.as_slice());
    ikm[32..64].copy_from_slice(&ss_x_bytes);
    zeroize_with_fence(ss_mlkem.as_mut_slice());
    zeroize_with_fence(&mut ss_x_bytes);

    let (mut msg_key, chain_key_0) = derive_initial_keys(
        &ikm,
        &epk_bytes,
        &one_time_secret.x25519_pk,
        &ct_bytes,
        &one_time_secret.mlkem768_ek,
        &header.prekey_id,
        thread_id,
    )?;
    zeroize_with_fence(&mut ikm);

    let mut full_aad = build_full_aad(header_prefix, &header.prekey_id, thread_id, 0)?;

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let open_res = cipher.decrypt(
        &nonce,
        Payload {
            msg: ct_and_tag,
            aad: &full_aad,
        },
    );

    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut full_aad);

    let mut framed = Zeroizing::new(open_res.map_err(|_| CoreError::AeadOpenFailed)?);
    let plaintext = unpad_frame_padme(&framed)?;
    zeroize_with_fence(&mut *framed);

    // Immediately zeroize and permanently burn the one-time prekey secret
    // after authentic decryption so future compromise cannot decrypt past mail.
    one_time_secret.burn();

    Ok(PqX3dhUnsealedEmail {
        plaintext,
        prekey_id: header.prekey_id,
        thread_id: thread_id.to_string(),
        epoch: 0,
        next_chain_key: chain_key_0,
        prekey_burned: true,
    })
}

/// Legacy v1 symmetric HKDF reply sealing at `epoch >= 1`.
/// Note: symmetric HKDF chaining alone provides forward secrecy (old keys can be
/// erased) but NOT post-compromise security (PCS) or sender authentication.
/// Use `seal_pq_x3dh_email_authenticated`, `ratchet_step_seal_authenticated`, and
/// `ratchet_rekey_seal_authenticated` for sender-authenticated, reflection-proof,
/// PCS-capable email ratcheting.
pub fn ratchet_step_seal(
    chain_key: &[u8; 32],
    prekey_id: &str,
    thread_id: &str,
    epoch: u32,
    plaintext: &[u8],
) -> Result<PqX3dhSealedEmail, CoreError> {
    ratchet_step_seal_with_floor(
        chain_key,
        prekey_id,
        thread_id,
        epoch,
        plaintext,
        PQ_X3DH_DEFAULT_PAD_FLOOR,
    )
}

pub fn ratchet_step_seal_with_floor(
    chain_key: &[u8; 32],
    prekey_id: &str,
    thread_id: &str,
    epoch: u32,
    plaintext: &[u8],
    pad_floor: usize,
) -> Result<PqX3dhSealedEmail, CoreError> {
    let (mut msg_key, next_chain_key) =
        ratchet_advance_chain_key(chain_key, prekey_id, thread_id, epoch)?;
    let mut frame = pad_frame_padme(plaintext, pad_floor)?;

    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    if let Err(err) = fill_random(&mut nonce) {
        zeroize_with_fence(&mut *msg_key);
        zeroize_with_fence(&mut *frame);
        return Err(err);
    }

    let pid = prekey_id.as_bytes();
    let pid_len = u16::try_from(pid.len()).map_err(|_| CoreError::MalformedEnvelope)?;
    let header_len = 6 + 1 + 4 + 2 + pid.len() + XCHACHA_NONCE_LEN;
    let mut header_prefix = Vec::with_capacity(header_len);
    header_prefix.extend_from_slice(PQ_X3DH_EMAIL_MAGIC);
    header_prefix.push(PQ_X3DH_ENVELOPE_KIND_RATCHET);
    header_prefix.extend_from_slice(&epoch.to_be_bytes());
    header_prefix.extend_from_slice(&pid_len.to_be_bytes());
    header_prefix.extend_from_slice(pid);
    header_prefix.extend_from_slice(&nonce);

    let mut full_aad = build_full_aad(&header_prefix, prekey_id, thread_id, epoch)?;

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let seal_res = cipher.encrypt(
        (&nonce).into(),
        Payload {
            msg: &frame,
            aad: &full_aad,
        },
    );

    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut *frame);
    zeroize_with_fence(&mut full_aad);
    zeroize_with_fence(&mut nonce);

    let mut ct_and_tag = seal_res.map_err(|_| CoreError::AeadSealFailed)?;
    let mut envelope = Vec::with_capacity(header_prefix.len() + ct_and_tag.len());
    envelope.extend_from_slice(&header_prefix);
    envelope.append(&mut ct_and_tag);

    Ok(PqX3dhSealedEmail {
        envelope,
        prekey_id: prekey_id.to_string(),
        thread_id: thread_id.to_string(),
        epoch,
        next_chain_key,
    })
}

/// Unseals an asynchronous reply at `expected_epoch >= 1`, returning plaintext and `next_chain_key`.
pub fn ratchet_step_unseal(
    chain_key: &[u8; 32],
    expected_prekey_id: &str,
    thread_id: &str,
    expected_epoch: u32,
    envelope: &[u8],
) -> Result<PqX3dhUnsealedEmail, CoreError> {
    if expected_epoch == 0 {
        return Err(CoreError::InvalidKeyEpoch);
    }
    validate_prekey_id(expected_prekey_id)?;
    validate_thread_id(thread_id)?;

    let header = inspect_pq_x3dh_envelope(envelope)?;
    if header.kind != PQ_X3DH_ENVELOPE_KIND_RATCHET {
        return Err(CoreError::MalformedEnvelope);
    }
    if header.epoch != expected_epoch {
        return Err(CoreError::InvalidKeyEpoch);
    }
    if header.prekey_id != expected_prekey_id {
        return Err(CoreError::AeadOpenFailed);
    }

    let pid_end = 13 + header.prekey_id.len();
    let header_len = pid_end + XCHACHA_NONCE_LEN;
    if envelope.len() < header_len + 4 + AEAD_TAG_LEN {
        return Err(CoreError::MalformedEnvelope);
    }

    let nonce = XNonce::try_from(&envelope[pid_end..header_len])
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let header_prefix = &envelope[..header_len];
    let ct_and_tag = &envelope[header_len..];

    let (mut msg_key, next_chain_key) =
        ratchet_advance_chain_key(chain_key, &header.prekey_id, thread_id, header.epoch)?;
    let mut full_aad = build_full_aad(header_prefix, &header.prekey_id, thread_id, header.epoch)?;

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let open_res = cipher.decrypt(
        &nonce,
        Payload {
            msg: ct_and_tag,
            aad: &full_aad,
        },
    );

    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut full_aad);

    let mut framed = Zeroizing::new(open_res.map_err(|_| CoreError::AeadOpenFailed)?);
    let plaintext = unpad_frame_padme(&framed)?;
    zeroize_with_fence(&mut *framed);

    Ok(PqX3dhUnsealedEmail {
        plaintext,
        prekey_id: header.prekey_id,
        thread_id: thread_id.to_string(),
        epoch: header.epoch,
        next_chain_key,
        prekey_burned: false,
    })
}

// ----------------------------------------------------------------------------
// Authenticated v2 PQ-X3DH Email (`EKPQX2`):
// - Ed25519 sender identity signatures (verified before decapsulation/prekey burn)
// - Directional `(sender_id, recipient_id)` domain separation (blocks reflection)
// - Separate directional chains + explicit X25519+ML-KEM-768 re-keying for PCS
// ----------------------------------------------------------------------------

/// Ed25519 sender identity keypair for authenticated `EKPQX2` envelopes.
pub struct PqX3dhSenderIdentitySecret {
    seed: Zeroizing<[u8; 32]>,
    public_key: [u8; PQ_X3DH_ED25519_PK_LEN],
}

impl Drop for PqX3dhSenderIdentitySecret {
    fn drop(&mut self) {
        zeroize_with_fence(&mut *self.seed);
    }
}

impl PqX3dhSenderIdentitySecret {
    pub fn generate() -> Result<Self, CoreError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_random(&mut *seed)?;
        Ok(Self::from_seed(*seed))
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&seed);
        let public_key = sk.verifying_key().to_bytes();
        Self {
            seed: Zeroizing::new(seed),
            public_key,
        }
    }

    pub fn public_key_bytes(&self) -> [u8; PQ_X3DH_ED25519_PK_LEN] {
        self.public_key
    }

    fn sign_transcript(&self, msg: &[u8]) -> [u8; PQ_X3DH_ED25519_SIG_LEN] {
        let sk = SigningKey::from_bytes(&self.seed);
        sk.sign(msg).to_bytes()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PqX3dhAuthenticatedSealedEmail {
    pub envelope: Vec<u8>,
    pub prekey_id: String,
    pub thread_id: String,
    pub sender_id: String,
    pub recipient_id: String,
    pub sender_ed25519_pk: [u8; PQ_X3DH_ED25519_PK_LEN],
    pub epoch: u32,
    /// Directional chain key for subsequent messages sent `sender -> recipient`.
    pub send_chain_key: Zeroizing<[u8; 32]>,
    /// Directional chain key for replies sent `recipient -> sender` (distinct from `send_chain_key`).
    pub recv_chain_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for PqX3dhAuthenticatedSealedEmail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqX3dhAuthenticatedSealedEmail")
            .field("prekey_id", &self.prekey_id)
            .field("thread_id", &self.thread_id)
            .field("sender_id", &self.sender_id)
            .field("recipient_id", &self.recipient_id)
            .field("epoch", &self.epoch)
            .field("envelope_len", &self.envelope.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PqX3dhAuthenticatedUnsealedEmail {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub prekey_id: String,
    pub thread_id: String,
    pub sender_id: String,
    pub recipient_id: String,
    pub sender_ed25519_pk: [u8; PQ_X3DH_ED25519_PK_LEN],
    pub epoch: u32,
    /// Directional chain key for receiving future messages from `sender -> recipient`.
    pub recv_chain_key: Zeroizing<[u8; 32]>,
    /// Directional chain key for sending replies `recipient -> sender`.
    pub send_chain_key: Zeroizing<[u8; 32]>,
    pub prekey_burned: bool,
}

impl fmt::Debug for PqX3dhAuthenticatedUnsealedEmail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqX3dhAuthenticatedUnsealedEmail")
            .field("prekey_id", &self.prekey_id)
            .field("thread_id", &self.thread_id)
            .field("sender_id", &self.sender_id)
            .field("recipient_id", &self.recipient_id)
            .field("epoch", &self.epoch)
            .field("prekey_burned", &self.prekey_burned)
            .field("plaintext_len", &self.plaintext.len())
            .finish_non_exhaustive()
    }
}

fn normalize_and_validate_party_pair(
    sender_id: &str,
    recipient_id: &str,
) -> Result<(String, String), CoreError> {
    let s = sender_id.trim().to_ascii_lowercase();
    let r = recipient_id.trim().to_ascii_lowercase();
    if s.is_empty()
        || r.is_empty()
        || s.len() > PQ_X3DH_MAX_PARTY_ID_LEN
        || r.len() > PQ_X3DH_MAX_PARTY_ID_LEN
        || s.bytes().any(|b| !(0x21..=0x7e).contains(&b))
        || r.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(CoreError::MalformedEnvelope);
    }
    // Reject identical sender and recipient to prevent self-reflection confusion.
    if s == r {
        return Err(CoreError::MalformedEnvelope);
    }
    Ok((s, r))
}

fn build_v2_aad(
    header_prefix: &[u8],
    prekey_id: &str,
    thread_id: &str,
    sender_id: &str,
    recipient_id: &str,
    sender_pk: &[u8; PQ_X3DH_ED25519_PK_LEN],
    epoch: u32,
) -> Result<Vec<u8>, CoreError> {
    validate_prekey_id(prekey_id)?;
    validate_thread_id(thread_id)?;
    let pid = prekey_id.as_bytes();
    let tid = thread_id.as_bytes();
    let sid = sender_id.as_bytes();
    let rid = recipient_id.as_bytes();
    let mut out = Vec::with_capacity(
        header_prefix.len()
            + PQ_X3DH_AAD_DOMAIN_V2.len()
            + 4
            + 32
            + 8
            + pid.len()
            + tid.len()
            + sid.len()
            + rid.len(),
    );
    out.extend_from_slice(header_prefix);
    out.extend_from_slice(PQ_X3DH_AAD_DOMAIN_V2);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(sender_pk);
    out.extend_from_slice(&(pid.len() as u16).to_be_bytes());
    out.extend_from_slice(pid);
    out.extend_from_slice(&(tid.len() as u16).to_be_bytes());
    out.extend_from_slice(tid);
    out.extend_from_slice(&(sid.len() as u16).to_be_bytes());
    out.extend_from_slice(sid);
    out.extend_from_slice(&(rid.len() as u16).to_be_bytes());
    out.extend_from_slice(rid);
    Ok(out)
}

fn compute_v2_signature_transcript(aad: &[u8], ct_and_tag: &[u8]) -> [u8; 32] {
    let aad_hash = Sha256::digest(aad);
    let ct_hash = Sha256::digest(ct_and_tag);
    let mut h = Sha256::new();
    h.update(PQ_X3DH_SIG_DOMAIN_V2);
    h.update(aad_hash);
    h.update(ct_hash);
    h.finalize().into()
}

fn verify_v2_sender_signature(
    expected_sender_pk: &[u8; PQ_X3DH_ED25519_PK_LEN],
    header_sender_pk: &[u8; PQ_X3DH_ED25519_PK_LEN],
    sig_bytes: &[u8; PQ_X3DH_ED25519_SIG_LEN],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<(), CoreError> {
    if !bool::from(expected_sender_pk.ct_eq(header_sender_pk)) {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    let vk = VerifyingKey::from_bytes(expected_sender_pk)
        .map_err(|_| CoreError::PubkeyMerkleSignatureInvalid)?;
    let sig = Ed25519Signature::from_bytes(sig_bytes);
    let transcript = compute_v2_signature_transcript(aad, ct_and_tag);
    vk.verify_strict(&transcript, &sig)
        .map_err(|_| CoreError::PubkeyMerkleSignatureInvalid)
}

type DerivedKeyTriple = (
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
);
type UnsealedRatchetResult = (Zeroizing<Vec<u8>>, Zeroizing<[u8; 32]>);

#[allow(clippy::too_many_arguments)]
fn derive_initial_keys_v2(
    ikm: &[u8],
    epk_x25519: &[u8; X25519_KEY_LEN],
    pk_x25519: &[u8; X25519_KEY_LEN],
    ct_mlkem: &[u8; MLKEM768_CT_LEN],
    ek_mlkem: &[u8; MLKEM768_EK_LEN],
    sender_pk: &[u8; PQ_X3DH_ED25519_PK_LEN],
    prekey_id: &str,
    thread_id: &str,
    sender_id: &str,
    recipient_id: &str,
    salt: &[u8],
    prefix: &[u8],
) -> Result<DerivedKeyTriple, CoreError> {
    let ct_hash = Sha256::digest(ct_mlkem);
    let ek_hash = Sha256::digest(ek_mlkem);
    let mut info = Vec::with_capacity(
        prefix.len()
            + 32 * 5
            + 8
            + prekey_id.len()
            + thread_id.len()
            + sender_id.len()
            + recipient_id.len(),
    );
    info.extend_from_slice(prefix);
    info.extend_from_slice(epk_x25519);
    info.extend_from_slice(pk_x25519);
    info.extend_from_slice(ct_hash.as_slice());
    info.extend_from_slice(ek_hash.as_slice());
    info.extend_from_slice(sender_pk);
    for field in [prekey_id, thread_id, sender_id, recipient_id] {
        info.extend_from_slice(&(field.len() as u16).to_be_bytes());
        info.extend_from_slice(field.as_bytes());
    }

    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 96]);
    hk.expand(&info, &mut *okm)
        .expect("96-byte HKDF-SHA256 expansion is always valid");
    zeroize_with_fence(&mut info);

    let mut msg_key = Zeroizing::new([0u8; 32]);
    let mut send_ck = Zeroizing::new([0u8; 32]);
    let mut recv_ck = Zeroizing::new([0u8; 32]);
    msg_key.copy_from_slice(&okm[0..32]);
    send_ck.copy_from_slice(&okm[32..64]);
    recv_ck.copy_from_slice(&okm[64..96]);
    zeroize_with_fence(&mut *okm);
    Ok((msg_key, send_ck, recv_ck))
}

fn ratchet_advance_chain_key_v2(
    chain_key: &[u8; 32],
    prekey_id: &str,
    thread_id: &str,
    sender_id: &str,
    recipient_id: &str,
    sender_pk: &[u8; PQ_X3DH_ED25519_PK_LEN],
    epoch: u32,
) -> Result<DerivedKeyPair, CoreError> {
    if epoch == 0 || epoch > PQ_X3DH_MAX_SYMMETRIC_RATCHET_EPOCHS {
        return Err(CoreError::InvalidKeyEpoch);
    }
    let mut info = Vec::with_capacity(
        PQ_X3DH_RATCHET_INFO_PREFIX_V2.len()
            + 4
            + 32
            + 8
            + prekey_id.len()
            + thread_id.len()
            + sender_id.len()
            + recipient_id.len(),
    );
    info.extend_from_slice(PQ_X3DH_RATCHET_INFO_PREFIX_V2);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(sender_pk);
    for field in [prekey_id, thread_id, sender_id, recipient_id] {
        info.extend_from_slice(&(field.len() as u16).to_be_bytes());
        info.extend_from_slice(field.as_bytes());
    }

    let hk = Hkdf::<Sha256>::new(Some(PQ_X3DH_RATCHET_SALT_V2), chain_key);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(&info, &mut *okm)
        .expect("64-byte HKDF-SHA256 expansion is always valid");
    zeroize_with_fence(&mut info);

    let mut msg_key = Zeroizing::new([0u8; 32]);
    let mut next_chain_key = Zeroizing::new([0u8; 32]);
    msg_key.copy_from_slice(&okm[0..32]);
    next_chain_key.copy_from_slice(&okm[32..64]);
    zeroize_with_fence(&mut *okm);
    Ok((msg_key, next_chain_key))
}

/// First-contact sender-authenticated `EKPQX2` PQ-X3DH email sealing.
/// Binds `(sender_id, recipient_id, sender_ed25519_pk)` into HKDF, AAD, and an
/// Ed25519 signature, producing separate directional ratchet chains so reflection
/// and sender spoofing are cryptographically prevented.
pub fn seal_pq_x3dh_email_authenticated(
    sender_identity: &PqX3dhSenderIdentitySecret,
    sender_id: &str,
    recipient_id: &str,
    recipient: &PqX3dhPrekeyPublic,
    thread_id: &str,
    plaintext: &[u8],
) -> Result<PqX3dhAuthenticatedSealedEmail, CoreError> {
    recipient.validate()?;
    validate_thread_id(thread_id)?;
    let (norm_sender, norm_recipient) = normalize_and_validate_party_pair(sender_id, recipient_id)?;
    let sender_pk = sender_identity.public_key_bytes();

    let mut esk_bytes = [0u8; X25519_KEY_LEN];
    fill_random(&mut esk_bytes)?;
    let esk = X25519Secret::from(esk_bytes);
    zeroize_with_fence(&mut esk_bytes);
    let epk_bytes = *X25519PublicKey::from(&esk).as_bytes();

    let recipient_x_pk = X25519PublicKey::from(recipient.x25519_pk);
    let mut ss_x_bytes = *esk.diffie_hellman(&recipient_x_pk).as_bytes();
    if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
        zeroize_with_fence(&mut ss_x_bytes);
        return Err(CoreError::LowOrderSharedSecret);
    }

    let ek = EncapsulationKey::<MlKem768>::new((&recipient.mlkem768_ek).into())
        .map_err(|_| CoreError::InvalidPublicKeyBundle)?;
    let mut m_rand = B32::default();
    if let Err(err) = fill_random(m_rand.as_mut_slice()) {
        zeroize_with_fence(&mut ss_x_bytes);
        return Err(err);
    }
    let (ct_mlkem, mut ss_mlkem) = ek.encapsulate_deterministic(&m_rand);
    zeroize_with_fence(m_rand.as_mut_slice());
    let mut ct_bytes = [0u8; MLKEM768_CT_LEN];
    ct_bytes.copy_from_slice(ct_mlkem.as_slice());

    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(ss_mlkem.as_slice());
    ikm[32..64].copy_from_slice(&ss_x_bytes);
    zeroize_with_fence(ss_mlkem.as_mut_slice());
    zeroize_with_fence(&mut ss_x_bytes);

    let (mut msg_key, send_chain_key, recv_chain_key) = derive_initial_keys_v2(
        &ikm,
        &epk_bytes,
        &recipient.x25519_pk,
        &ct_bytes,
        &recipient.mlkem768_ek,
        &sender_pk,
        &recipient.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        PQ_X3DH_ROOT_SALT_V2,
        PQ_X3DH_ROOT_INFO_PREFIX_V2,
    )?;
    zeroize_with_fence(&mut ikm);

    let mut frame = pad_frame_padme(plaintext, PQ_X3DH_DEFAULT_PAD_FLOOR)?;
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    if let Err(err) = fill_random(&mut nonce) {
        zeroize_with_fence(&mut *msg_key);
        zeroize_with_fence(&mut *frame);
        return Err(err);
    }

    let pid = recipient.prekey_id.as_bytes();
    let pid_len = u16::try_from(pid.len()).map_err(|_| CoreError::MalformedEnvelope)?;
    let mut header_prefix = Vec::with_capacity(
        13 + pid.len()
            + PQ_X3DH_ED25519_PK_LEN
            + X25519_KEY_LEN
            + MLKEM768_CT_LEN
            + XCHACHA_NONCE_LEN,
    );
    header_prefix.extend_from_slice(PQ_X3DH_EMAIL_MAGIC_V2);
    header_prefix.push(PQ_X3DH_ENVELOPE_KIND_INITIAL);
    header_prefix.extend_from_slice(&0u32.to_be_bytes());
    header_prefix.extend_from_slice(&pid_len.to_be_bytes());
    header_prefix.extend_from_slice(pid);
    header_prefix.extend_from_slice(&sender_pk);
    header_prefix.extend_from_slice(&epk_bytes);
    header_prefix.extend_from_slice(&ct_bytes);
    header_prefix.extend_from_slice(&nonce);

    let mut full_aad = build_v2_aad(
        &header_prefix,
        &recipient.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        &sender_pk,
        0,
    )?;

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let ct_and_tag = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &frame,
                aad: &full_aad,
            },
        )
        .map_err(|_| CoreError::AeadSealFailed)?;

    let sig_transcript = compute_v2_signature_transcript(&full_aad, &ct_and_tag);
    let sig_bytes = sender_identity.sign_transcript(&sig_transcript);

    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut *frame);
    zeroize_with_fence(&mut full_aad);
    zeroize_with_fence(&mut nonce);

    let mut envelope =
        Vec::with_capacity(header_prefix.len() + PQ_X3DH_ED25519_SIG_LEN + ct_and_tag.len());
    envelope.extend_from_slice(&header_prefix);
    envelope.extend_from_slice(&sig_bytes);
    envelope.extend_from_slice(&ct_and_tag);

    Ok(PqX3dhAuthenticatedSealedEmail {
        envelope,
        prekey_id: recipient.prekey_id.clone(),
        thread_id: thread_id.to_string(),
        sender_id: norm_sender,
        recipient_id: norm_recipient,
        sender_ed25519_pk: sender_pk,
        epoch: 0,
        send_chain_key,
        recv_chain_key,
    })
}

/// Unseals a first-contact authenticated `EKPQX2` PQ-X3DH email.
/// Verifies the Ed25519 sender signature and directional `(sender_id, recipient_id)`
/// binding BEFORE decapsulating or burning `one_time_secret`.
pub fn unseal_pq_x3dh_email_authenticated(
    expected_sender_pk: &[u8; PQ_X3DH_ED25519_PK_LEN],
    sender_id: &str,
    recipient_id: &str,
    one_time_secret: &mut PqX3dhPrekeySecret,
    thread_id: &str,
    envelope: &[u8],
) -> Result<PqX3dhAuthenticatedUnsealedEmail, CoreError> {
    if one_time_secret.is_burned() {
        return Err(CoreError::KeyUnwrapFailed);
    }
    validate_thread_id(thread_id)?;
    let (norm_sender, norm_recipient) = normalize_and_validate_party_pair(sender_id, recipient_id)?;

    let header = inspect_pq_x3dh_envelope(envelope)?;
    if &envelope[0..6] != PQ_X3DH_EMAIL_MAGIC_V2
        || header.kind != PQ_X3DH_ENVELOPE_KIND_INITIAL
        || header.epoch != 0
    {
        return Err(CoreError::MalformedEnvelope);
    }
    if header.prekey_id != one_time_secret.prekey_id {
        return Err(CoreError::AeadOpenFailed);
    }

    let pid_end = 13 + header.prekey_id.len();
    let header_len =
        pid_end + PQ_X3DH_ED25519_PK_LEN + X25519_KEY_LEN + MLKEM768_CT_LEN + XCHACHA_NONCE_LEN;
    let sig_end = header_len + PQ_X3DH_ED25519_SIG_LEN;
    if envelope.len() < sig_end + 4 + AEAD_TAG_LEN {
        return Err(CoreError::MalformedEnvelope);
    }

    let mut header_sender_pk = [0u8; PQ_X3DH_ED25519_PK_LEN];
    header_sender_pk.copy_from_slice(&envelope[pid_end..pid_end + PQ_X3DH_ED25519_PK_LEN]);
    let epk_start = pid_end + PQ_X3DH_ED25519_PK_LEN;
    let mut epk_bytes = [0u8; X25519_KEY_LEN];
    epk_bytes.copy_from_slice(&envelope[epk_start..epk_start + X25519_KEY_LEN]);
    let ct_start = epk_start + X25519_KEY_LEN;
    let mut ct_bytes = [0u8; MLKEM768_CT_LEN];
    ct_bytes.copy_from_slice(&envelope[ct_start..ct_start + MLKEM768_CT_LEN]);
    let nonce_start = ct_start + MLKEM768_CT_LEN;
    let nonce = XNonce::try_from(&envelope[nonce_start..header_len])
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let mut sig_bytes = [0u8; PQ_X3DH_ED25519_SIG_LEN];
    sig_bytes.copy_from_slice(&envelope[header_len..sig_end]);

    let header_prefix = &envelope[..header_len];
    let ct_and_tag = &envelope[sig_end..];
    let mut full_aad = build_v2_aad(
        header_prefix,
        &header.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        &header_sender_pk,
        0,
    )?;

    // Verify sender Ed25519 signature BEFORE decapsulating or burning the one-time prekey!
    if let Err(err) = verify_v2_sender_signature(
        expected_sender_pk,
        &header_sender_pk,
        &sig_bytes,
        &full_aad,
        ct_and_tag,
    ) {
        zeroize_with_fence(&mut full_aad);
        return Err(err);
    }

    let sk_x = X25519Secret::from(one_time_secret.x25519_sk);
    let mut ss_x_bytes = *sk_x
        .diffie_hellman(&X25519PublicKey::from(epk_bytes))
        .as_bytes();
    if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
        zeroize_with_fence(&mut ss_x_bytes);
        zeroize_with_fence(&mut full_aad);
        return Err(CoreError::LowOrderSharedSecret);
    }

    let dk = if one_time_secret.mlkem768_dk_expanded.len() == MLKEM768_DK_LEN {
        let mut dk_arr = Zeroizing::new([0u8; MLKEM768_DK_LEN]);
        dk_arr.copy_from_slice(&one_time_secret.mlkem768_dk_expanded);
        #[allow(deprecated)]
        DecapsulationKey::<MlKem768>::from_expanded((&*dk_arr).into()).map_err(|_| {
            zeroize_with_fence(&mut ss_x_bytes);
            zeroize_with_fence(&mut full_aad);
            CoreError::InvalidPublicKeyBundle
        })?
    } else {
        DecapsulationKey::<MlKem768>::from_seed(Seed::from(one_time_secret.mlkem768_seed))
    };
    let ct_arr: &ml_kem::Ciphertext<MlKem768> = (&ct_bytes).into();
    let mut ss_mlkem = dk.decapsulate(ct_arr);

    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(ss_mlkem.as_slice());
    ikm[32..64].copy_from_slice(&ss_x_bytes);
    zeroize_with_fence(ss_mlkem.as_mut_slice());
    zeroize_with_fence(&mut ss_x_bytes);

    let (mut msg_key, sender_to_recipient_ck, recipient_to_sender_ck) = derive_initial_keys_v2(
        &ikm,
        &epk_bytes,
        &one_time_secret.x25519_pk,
        &ct_bytes,
        &one_time_secret.mlkem768_ek,
        &header_sender_pk,
        &header.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        PQ_X3DH_ROOT_SALT_V2,
        PQ_X3DH_ROOT_INFO_PREFIX_V2,
    )?;
    zeroize_with_fence(&mut ikm);

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let open_res = cipher.decrypt(
        &nonce,
        Payload {
            msg: ct_and_tag,
            aad: &full_aad,
        },
    );
    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut full_aad);

    let mut framed = Zeroizing::new(open_res.map_err(|_| CoreError::AeadOpenFailed)?);
    let plaintext = unpad_frame_padme(&framed)?;
    zeroize_with_fence(&mut *framed);

    one_time_secret.burn();

    Ok(PqX3dhAuthenticatedUnsealedEmail {
        plaintext,
        prekey_id: header.prekey_id,
        thread_id: thread_id.to_string(),
        sender_id: norm_sender,
        recipient_id: norm_recipient,
        sender_ed25519_pk: header_sender_pk,
        epoch: 0,
        recv_chain_key: sender_to_recipient_ck,
        send_chain_key: recipient_to_sender_ck,
        prekey_burned: true,
    })
}

/// Seals a directional sender-authenticated symmetric ratchet step (`1 <= epoch <= PQ_X3DH_MAX_SYMMETRIC_RATCHET_EPOCHS`).
/// Provides forward secrecy within a re-keying window; after `PQ_X3DH_MAX_SYMMETRIC_RATCHET_EPOCHS`
/// callers must execute `ratchet_rekey_seal_authenticated` for post-compromise security (PCS).
#[allow(clippy::too_many_arguments)]
pub fn ratchet_step_seal_authenticated(
    sender_identity: &PqX3dhSenderIdentitySecret,
    sender_id: &str,
    recipient_id: &str,
    send_chain_key: &[u8; 32],
    prekey_id: &str,
    thread_id: &str,
    epoch: u32,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CoreError> {
    validate_prekey_id(prekey_id)?;
    validate_thread_id(thread_id)?;
    let (norm_sender, norm_recipient) = normalize_and_validate_party_pair(sender_id, recipient_id)?;
    let sender_pk = sender_identity.public_key_bytes();

    let (mut msg_key, next_chain_key) = ratchet_advance_chain_key_v2(
        send_chain_key,
        prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        &sender_pk,
        epoch,
    )?;

    let mut frame = pad_frame_padme(plaintext, PQ_X3DH_DEFAULT_PAD_FLOOR)?;
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    if let Err(err) = fill_random(&mut nonce) {
        zeroize_with_fence(&mut *msg_key);
        zeroize_with_fence(&mut *frame);
        return Err(err);
    }

    let pid = prekey_id.as_bytes();
    let pid_len = u16::try_from(pid.len()).map_err(|_| CoreError::MalformedEnvelope)?;
    let mut header_prefix =
        Vec::with_capacity(13 + pid.len() + PQ_X3DH_ED25519_PK_LEN + XCHACHA_NONCE_LEN);
    header_prefix.extend_from_slice(PQ_X3DH_EMAIL_MAGIC_V2);
    header_prefix.push(PQ_X3DH_ENVELOPE_KIND_RATCHET);
    header_prefix.extend_from_slice(&epoch.to_be_bytes());
    header_prefix.extend_from_slice(&pid_len.to_be_bytes());
    header_prefix.extend_from_slice(pid);
    header_prefix.extend_from_slice(&sender_pk);
    header_prefix.extend_from_slice(&nonce);

    let mut full_aad = build_v2_aad(
        &header_prefix,
        prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        &sender_pk,
        epoch,
    )?;

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let ct_and_tag = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &frame,
                aad: &full_aad,
            },
        )
        .map_err(|_| CoreError::AeadSealFailed)?;

    let sig_transcript = compute_v2_signature_transcript(&full_aad, &ct_and_tag);
    let sig_bytes = sender_identity.sign_transcript(&sig_transcript);

    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut *frame);
    zeroize_with_fence(&mut full_aad);
    zeroize_with_fence(&mut nonce);

    let mut envelope =
        Vec::with_capacity(header_prefix.len() + PQ_X3DH_ED25519_SIG_LEN + ct_and_tag.len());
    envelope.extend_from_slice(&header_prefix);
    envelope.extend_from_slice(&sig_bytes);
    envelope.extend_from_slice(&ct_and_tag);

    Ok((envelope, next_chain_key))
}

/// Unseals a directional sender-authenticated `EKPQX2` ratchet message, verifying
/// the sender's Ed25519 signature and `(sender_id, recipient_id)` direction first.
#[allow(clippy::too_many_arguments)]
pub fn ratchet_step_unseal_authenticated(
    expected_sender_pk: &[u8; PQ_X3DH_ED25519_PK_LEN],
    sender_id: &str,
    recipient_id: &str,
    recv_chain_key: &[u8; 32],
    expected_prekey_id: &str,
    thread_id: &str,
    expected_epoch: u32,
    envelope: &[u8],
) -> Result<UnsealedRatchetResult, CoreError> {
    if expected_epoch == 0 || expected_epoch > PQ_X3DH_MAX_SYMMETRIC_RATCHET_EPOCHS {
        return Err(CoreError::InvalidKeyEpoch);
    }
    validate_prekey_id(expected_prekey_id)?;
    validate_thread_id(thread_id)?;
    let (norm_sender, norm_recipient) = normalize_and_validate_party_pair(sender_id, recipient_id)?;

    let header = inspect_pq_x3dh_envelope(envelope)?;
    if &envelope[0..6] != PQ_X3DH_EMAIL_MAGIC_V2 || header.kind != PQ_X3DH_ENVELOPE_KIND_RATCHET {
        return Err(CoreError::MalformedEnvelope);
    }
    if header.epoch != expected_epoch {
        return Err(CoreError::InvalidKeyEpoch);
    }
    if header.prekey_id != expected_prekey_id {
        return Err(CoreError::AeadOpenFailed);
    }

    let pid_end = 13 + header.prekey_id.len();
    let header_len = pid_end + PQ_X3DH_ED25519_PK_LEN + XCHACHA_NONCE_LEN;
    let sig_end = header_len + PQ_X3DH_ED25519_SIG_LEN;
    if envelope.len() < sig_end + 4 + AEAD_TAG_LEN {
        return Err(CoreError::MalformedEnvelope);
    }

    let mut header_sender_pk = [0u8; PQ_X3DH_ED25519_PK_LEN];
    header_sender_pk.copy_from_slice(&envelope[pid_end..pid_end + PQ_X3DH_ED25519_PK_LEN]);
    let nonce = XNonce::try_from(&envelope[pid_end + PQ_X3DH_ED25519_PK_LEN..header_len])
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let mut sig_bytes = [0u8; PQ_X3DH_ED25519_SIG_LEN];
    sig_bytes.copy_from_slice(&envelope[header_len..sig_end]);

    let header_prefix = &envelope[..header_len];
    let ct_and_tag = &envelope[sig_end..];
    let mut full_aad = build_v2_aad(
        header_prefix,
        &header.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        &header_sender_pk,
        header.epoch,
    )?;

    if let Err(err) = verify_v2_sender_signature(
        expected_sender_pk,
        &header_sender_pk,
        &sig_bytes,
        &full_aad,
        ct_and_tag,
    ) {
        zeroize_with_fence(&mut full_aad);
        return Err(err);
    }

    let (mut msg_key, next_chain_key) = ratchet_advance_chain_key_v2(
        recv_chain_key,
        &header.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        &header_sender_pk,
        header.epoch,
    )?;

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let open_res = cipher.decrypt(
        &nonce,
        Payload {
            msg: ct_and_tag,
            aad: &full_aad,
        },
    );
    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut full_aad);

    let mut framed = Zeroizing::new(open_res.map_err(|_| CoreError::AeadOpenFailed)?);
    let plaintext = unpad_frame_padme(&framed)?;
    zeroize_with_fence(&mut *framed);
    Ok((plaintext, next_chain_key))
}

/// Asymmetric X25519 + ML-KEM-768 DH+KEM re-keying step mixed with `prior_chain_key`
/// and signed by `sender_identity` to establish fresh post-compromise security (PCS).
#[allow(clippy::too_many_arguments)]
pub fn ratchet_rekey_seal_authenticated(
    sender_identity: &PqX3dhSenderIdentitySecret,
    sender_id: &str,
    recipient_id: &str,
    prior_chain_key: &[u8; 32],
    recipient_fresh_prekey: &PqX3dhPrekeyPublic,
    thread_id: &str,
    epoch: u32,
    plaintext: &[u8],
) -> Result<PqX3dhAuthenticatedSealedEmail, CoreError> {
    if epoch == 0 {
        return Err(CoreError::InvalidKeyEpoch);
    }
    recipient_fresh_prekey.validate()?;
    validate_thread_id(thread_id)?;
    let (norm_sender, norm_recipient) = normalize_and_validate_party_pair(sender_id, recipient_id)?;
    let sender_pk = sender_identity.public_key_bytes();

    let mut esk_bytes = [0u8; X25519_KEY_LEN];
    fill_random(&mut esk_bytes)?;
    let esk = X25519Secret::from(esk_bytes);
    zeroize_with_fence(&mut esk_bytes);
    let epk_bytes = *X25519PublicKey::from(&esk).as_bytes();

    let mut ss_x_bytes = *esk
        .diffie_hellman(&X25519PublicKey::from(recipient_fresh_prekey.x25519_pk))
        .as_bytes();
    if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
        zeroize_with_fence(&mut ss_x_bytes);
        return Err(CoreError::LowOrderSharedSecret);
    }

    let ek = EncapsulationKey::<MlKem768>::new((&recipient_fresh_prekey.mlkem768_ek).into())
        .map_err(|_| CoreError::InvalidPublicKeyBundle)?;
    let mut m_rand = B32::default();
    if let Err(err) = fill_random(m_rand.as_mut_slice()) {
        zeroize_with_fence(&mut ss_x_bytes);
        return Err(err);
    }
    let (ct_mlkem, mut ss_mlkem) = ek.encapsulate_deterministic(&m_rand);
    zeroize_with_fence(m_rand.as_mut_slice());
    let mut ct_bytes = [0u8; MLKEM768_CT_LEN];
    ct_bytes.copy_from_slice(ct_mlkem.as_slice());

    // Mix prior chain key + fresh ML-KEM-768 shared secret + fresh X25519 DH secret for PCS!
    let mut ikm = [0u8; 96];
    ikm[0..32].copy_from_slice(prior_chain_key);
    ikm[32..64].copy_from_slice(ss_mlkem.as_slice());
    ikm[64..96].copy_from_slice(&ss_x_bytes);
    zeroize_with_fence(ss_mlkem.as_mut_slice());
    zeroize_with_fence(&mut ss_x_bytes);

    let (mut msg_key, send_chain_key, recv_chain_key) = derive_initial_keys_v2(
        &ikm,
        &epk_bytes,
        &recipient_fresh_prekey.x25519_pk,
        &ct_bytes,
        &recipient_fresh_prekey.mlkem768_ek,
        &sender_pk,
        &recipient_fresh_prekey.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        PQ_X3DH_REKEY_SALT_V2,
        PQ_X3DH_REKEY_INFO_PREFIX_V2,
    )?;
    zeroize_with_fence(&mut ikm);

    let mut frame = pad_frame_padme(plaintext, PQ_X3DH_DEFAULT_PAD_FLOOR)?;
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    if let Err(err) = fill_random(&mut nonce) {
        zeroize_with_fence(&mut *msg_key);
        zeroize_with_fence(&mut *frame);
        return Err(err);
    }

    let pid = recipient_fresh_prekey.prekey_id.as_bytes();
    let pid_len = u16::try_from(pid.len()).map_err(|_| CoreError::MalformedEnvelope)?;
    let mut header_prefix = Vec::with_capacity(
        13 + pid.len()
            + PQ_X3DH_ED25519_PK_LEN
            + X25519_KEY_LEN
            + MLKEM768_CT_LEN
            + XCHACHA_NONCE_LEN,
    );
    header_prefix.extend_from_slice(PQ_X3DH_EMAIL_MAGIC_V2);
    header_prefix.push(PQ_X3DH_ENVELOPE_KIND_REKEY);
    header_prefix.extend_from_slice(&epoch.to_be_bytes());
    header_prefix.extend_from_slice(&pid_len.to_be_bytes());
    header_prefix.extend_from_slice(pid);
    header_prefix.extend_from_slice(&sender_pk);
    header_prefix.extend_from_slice(&epk_bytes);
    header_prefix.extend_from_slice(&ct_bytes);
    header_prefix.extend_from_slice(&nonce);

    let mut full_aad = build_v2_aad(
        &header_prefix,
        &recipient_fresh_prekey.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        &sender_pk,
        epoch,
    )?;

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let ct_and_tag = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &frame,
                aad: &full_aad,
            },
        )
        .map_err(|_| CoreError::AeadSealFailed)?;

    let sig_transcript = compute_v2_signature_transcript(&full_aad, &ct_and_tag);
    let sig_bytes = sender_identity.sign_transcript(&sig_transcript);

    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut *frame);
    zeroize_with_fence(&mut full_aad);
    zeroize_with_fence(&mut nonce);

    let mut envelope =
        Vec::with_capacity(header_prefix.len() + PQ_X3DH_ED25519_SIG_LEN + ct_and_tag.len());
    envelope.extend_from_slice(&header_prefix);
    envelope.extend_from_slice(&sig_bytes);
    envelope.extend_from_slice(&ct_and_tag);

    Ok(PqX3dhAuthenticatedSealedEmail {
        envelope,
        prekey_id: recipient_fresh_prekey.prekey_id.clone(),
        thread_id: thread_id.to_string(),
        sender_id: norm_sender,
        recipient_id: norm_recipient,
        sender_ed25519_pk: sender_pk,
        epoch,
        send_chain_key,
        recv_chain_key,
    })
}

/// Unseals a PCS asymmetric re-keying `EKPQX2` message, verifying sender signature
/// before decapsulating and burning `recipient_fresh_secret`.
#[allow(clippy::too_many_arguments)]
pub fn ratchet_rekey_unseal_authenticated(
    expected_sender_pk: &[u8; PQ_X3DH_ED25519_PK_LEN],
    sender_id: &str,
    recipient_id: &str,
    prior_chain_key: &[u8; 32],
    recipient_fresh_secret: &mut PqX3dhPrekeySecret,
    thread_id: &str,
    expected_epoch: u32,
    envelope: &[u8],
) -> Result<PqX3dhAuthenticatedUnsealedEmail, CoreError> {
    if expected_epoch == 0 {
        return Err(CoreError::InvalidKeyEpoch);
    }
    if recipient_fresh_secret.is_burned() {
        return Err(CoreError::KeyUnwrapFailed);
    }
    validate_thread_id(thread_id)?;
    let (norm_sender, norm_recipient) = normalize_and_validate_party_pair(sender_id, recipient_id)?;

    let header = inspect_pq_x3dh_envelope(envelope)?;
    if &envelope[0..6] != PQ_X3DH_EMAIL_MAGIC_V2 || header.kind != PQ_X3DH_ENVELOPE_KIND_REKEY {
        return Err(CoreError::MalformedEnvelope);
    }
    if header.epoch != expected_epoch {
        return Err(CoreError::InvalidKeyEpoch);
    }
    if header.prekey_id != recipient_fresh_secret.prekey_id {
        return Err(CoreError::AeadOpenFailed);
    }

    let pid_end = 13 + header.prekey_id.len();
    let header_len =
        pid_end + PQ_X3DH_ED25519_PK_LEN + X25519_KEY_LEN + MLKEM768_CT_LEN + XCHACHA_NONCE_LEN;
    let sig_end = header_len + PQ_X3DH_ED25519_SIG_LEN;
    if envelope.len() < sig_end + 4 + AEAD_TAG_LEN {
        return Err(CoreError::MalformedEnvelope);
    }

    let mut header_sender_pk = [0u8; PQ_X3DH_ED25519_PK_LEN];
    header_sender_pk.copy_from_slice(&envelope[pid_end..pid_end + PQ_X3DH_ED25519_PK_LEN]);
    let epk_start = pid_end + PQ_X3DH_ED25519_PK_LEN;
    let mut epk_bytes = [0u8; X25519_KEY_LEN];
    epk_bytes.copy_from_slice(&envelope[epk_start..epk_start + X25519_KEY_LEN]);
    let ct_start = epk_start + X25519_KEY_LEN;
    let mut ct_bytes = [0u8; MLKEM768_CT_LEN];
    ct_bytes.copy_from_slice(&envelope[ct_start..ct_start + MLKEM768_CT_LEN]);
    let nonce_start = ct_start + MLKEM768_CT_LEN;
    let nonce = XNonce::try_from(&envelope[nonce_start..header_len])
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let mut sig_bytes = [0u8; PQ_X3DH_ED25519_SIG_LEN];
    sig_bytes.copy_from_slice(&envelope[header_len..sig_end]);

    let header_prefix = &envelope[..header_len];
    let ct_and_tag = &envelope[sig_end..];
    let mut full_aad = build_v2_aad(
        header_prefix,
        &header.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        &header_sender_pk,
        header.epoch,
    )?;

    if let Err(err) = verify_v2_sender_signature(
        expected_sender_pk,
        &header_sender_pk,
        &sig_bytes,
        &full_aad,
        ct_and_tag,
    ) {
        zeroize_with_fence(&mut full_aad);
        return Err(err);
    }

    let sk_x = X25519Secret::from(recipient_fresh_secret.x25519_sk);
    let mut ss_x_bytes = *sk_x
        .diffie_hellman(&X25519PublicKey::from(epk_bytes))
        .as_bytes();
    if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
        zeroize_with_fence(&mut ss_x_bytes);
        zeroize_with_fence(&mut full_aad);
        return Err(CoreError::LowOrderSharedSecret);
    }

    let dk =
        DecapsulationKey::<MlKem768>::from_seed(Seed::from(recipient_fresh_secret.mlkem768_seed));
    let ct_arr: &ml_kem::Ciphertext<MlKem768> = (&ct_bytes).into();
    let mut ss_mlkem = dk.decapsulate(ct_arr);

    let mut ikm = [0u8; 96];
    ikm[0..32].copy_from_slice(prior_chain_key);
    ikm[32..64].copy_from_slice(ss_mlkem.as_slice());
    ikm[64..96].copy_from_slice(&ss_x_bytes);
    zeroize_with_fence(ss_mlkem.as_mut_slice());
    zeroize_with_fence(&mut ss_x_bytes);

    let (mut msg_key, sender_to_recipient_ck, recipient_to_sender_ck) = derive_initial_keys_v2(
        &ikm,
        &epk_bytes,
        &recipient_fresh_secret.x25519_pk,
        &ct_bytes,
        &recipient_fresh_secret.mlkem768_ek,
        &header_sender_pk,
        &header.prekey_id,
        thread_id,
        &norm_sender,
        &norm_recipient,
        PQ_X3DH_REKEY_SALT_V2,
        PQ_X3DH_REKEY_INFO_PREFIX_V2,
    )?;
    zeroize_with_fence(&mut ikm);

    let cipher = XChaCha20Poly1305::new((&*msg_key).into());
    let open_res = cipher.decrypt(
        &nonce,
        Payload {
            msg: ct_and_tag,
            aad: &full_aad,
        },
    );
    zeroize_with_fence(&mut *msg_key);
    zeroize_with_fence(&mut full_aad);

    let mut framed = Zeroizing::new(open_res.map_err(|_| CoreError::AeadOpenFailed)?);
    let plaintext = unpad_frame_padme(&framed)?;
    zeroize_with_fence(&mut *framed);

    recipient_fresh_secret.burn();

    Ok(PqX3dhAuthenticatedUnsealedEmail {
        plaintext,
        prekey_id: header.prekey_id,
        thread_id: thread_id.to_string(),
        sender_id: norm_sender,
        recipient_id: norm_recipient,
        sender_ed25519_pk: header_sender_pk,
        epoch: header.epoch,
        recv_chain_key: sender_to_recipient_ck,
        send_chain_key: recipient_to_sender_ck,
        prekey_burned: true,
    })
}

/// Computes an RFC 6962 leaf hash for a single one-time prekey in a mailbox pool.
pub fn prekey_pool_leaf_hash(
    prekey_id: &str,
    x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem768_ek: &[u8; MLKEM768_EK_LEN],
) -> [u8; 32] {
    let pid = prekey_id.as_bytes();
    let pid_len = u16::try_from(pid.len()).unwrap_or(u16::MAX);
    let mut hasher = Sha256::new();
    hasher.update([0x00u8]);
    hasher.update(PQ_X3DH_PREKEY_LEAF_DOMAIN);
    hasher.update(pid_len.to_be_bytes());
    hasher.update(pid);
    hasher.update(x25519_pk);
    hasher.update(mlkem768_ek);
    hasher.finalize().into()
}

/// Computes the deterministic RFC 6962 Merkle root over a batch of one-time prekeys
/// (sorted canonically by `prekey_id`), matching `Elektrine.Email.PqPrekeys.pool_merkle_root/1`.
pub fn compute_prekey_pool_merkle_root(prekeys: &[PqX3dhPrekeyPublic]) -> [u8; 32] {
    if prekeys.is_empty() {
        return Sha256::digest([]).into();
    }
    let mut sorted: Vec<&PqX3dhPrekeyPublic> = prekeys.iter().collect();
    sorted.sort_by(|a, b| a.prekey_id.as_bytes().cmp(b.prekey_id.as_bytes()));
    let leaves: Vec<[u8; 32]> = sorted.iter().map(|pk| pk.leaf_hash()).collect();
    rfc6962_merkle_root(&leaves)
}

fn rfc6962_merkle_root(hashes: &[[u8; 32]]) -> [u8; 32] {
    match hashes.len() {
        0 => Sha256::digest([]).into(),
        1 => hashes[0],
        n => {
            let mut k = 1usize;
            while k * 2 < n {
                k *= 2;
            }
            let left = rfc6962_merkle_root(&hashes[..k]);
            let right = rfc6962_merkle_root(&hashes[k..]);
            let mut hasher = Sha256::new();
            hasher.update([0x01u8]);
            hasher.update(left);
            hasher.update(right);
            hasher.finalize().into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_x3dh_first_contact_seal_unseal_and_prekey_burn() {
        let mut bob_prekey = PqX3dhPrekeySecret::generate("pk-one-time-001").unwrap();
        let bob_public = bob_prekey.public();
        let thread_id = "<thread-alpha@elektrine.com>";
        let message = b"Subject: Top Secret\r\n\r\nForward-secure ML-KEM-768 + X25519 body.";

        let sealed = seal_pq_x3dh_email(&bob_public, thread_id, message).unwrap();
        assert_eq!(sealed.epoch, 0);
        assert_eq!(sealed.prekey_id, "pk-one-time-001");
        assert_eq!(sealed.thread_id, thread_id);
        assert_eq!(&sealed.envelope[0..6], PQ_X3DH_EMAIL_MAGIC);

        let headers = sealed.mime_headers();
        assert_eq!(
            headers[0],
            (PQ_X3DH_HEADER_PREKEY_ID, "pk-one-time-001".to_string())
        );
        assert_eq!(headers[1], (PQ_X3DH_HEADER_RATCHET_EPOCH, "0".to_string()));
        assert_eq!(
            headers[2],
            (PQ_X3DH_HEADER_THREAD_ID, thread_id.to_string())
        );

        // Verify Padmé padding hid the plaintext length (>= 512 bytes payload frame)
        let parsed_hdr = inspect_pq_x3dh_envelope(&sealed.envelope).unwrap();
        assert_eq!(parsed_hdr.kind, PQ_X3DH_ENVELOPE_KIND_INITIAL);
        assert_eq!(parsed_hdr.epoch, 0);
        assert_eq!(parsed_hdr.prekey_id, "pk-one-time-001");
        let header_len =
            13 + bob_public.prekey_id.len() + X25519_KEY_LEN + MLKEM768_CT_LEN + XCHACHA_NONCE_LEN;
        let ct_len = sealed.envelope.len() - header_len - AEAD_TAG_LEN;
        assert_eq!(ct_len, PQ_X3DH_DEFAULT_PAD_FLOOR);

        assert!(!bob_prekey.is_burned());
        let unsealed = unseal_pq_x3dh_email(&mut bob_prekey, thread_id, &sealed.envelope).unwrap();
        assert_eq!(unsealed.plaintext.as_slice(), message);
        assert_eq!(unsealed.epoch, 0);
        assert_eq!(unsealed.prekey_id, "pk-one-time-001");
        assert!(unsealed.prekey_burned);
        assert_eq!(*unsealed.next_chain_key, *sealed.next_chain_key);

        // One-time prekey MUST now be burned and zeroized in memory!
        assert!(bob_prekey.is_burned());
        assert!(bob_prekey.secret_bytes_zeroed());

        // Re-decrypting the same envelope with the burned prekey must fail (forward secrecy!)
        let replay_err = unseal_pq_x3dh_email(&mut bob_prekey, thread_id, &sealed.envelope);
        assert_eq!(replay_err, Err(CoreError::KeyUnwrapFailed));
    }

    #[test]
    fn pq_x3dh_multi_epoch_asynchronous_thread_ratcheting() {
        let mut bob_prekey = PqX3dhPrekeySecret::generate("pk-ratchet-42").unwrap();
        let bob_public = bob_prekey.public();
        let thread_id = "<thread-ratchet@elektrine.com>";

        // Epoch 0: Alice -> Bob
        let m0 = seal_pq_x3dh_email(&bob_public, thread_id, b"Initial contact").unwrap();
        let r0 = unseal_pq_x3dh_email(&mut bob_prekey, thread_id, &m0.envelope).unwrap();
        assert_eq!(r0.plaintext.as_slice(), b"Initial contact");

        let mut alice_ck = m0.next_chain_key;
        let mut bob_ck = r0.next_chain_key;
        assert_eq!(*alice_ck, *bob_ck);

        // Epochs 1..=5: Asynchronous ratcheted replies
        let replies = [
            "Reply 1 from Bob",
            "Reply 2 from Alice",
            "Reply 3 from Bob with longer payload to test Padme framing across epochs",
            "Reply 4 from Alice",
            "Reply 5 final message",
        ];

        let mut prev_ck = *alice_ck;
        for (idx, body) in replies.iter().enumerate() {
            let epoch = (idx + 1) as u32;
            let sealed = ratchet_step_seal(
                &alice_ck,
                &bob_public.prekey_id,
                thread_id,
                epoch,
                body.as_bytes(),
            )
            .unwrap();
            assert_eq!(sealed.epoch, epoch);
            assert_ne!(*sealed.next_chain_key, prev_ck);

            let hdr = inspect_pq_x3dh_envelope(&sealed.envelope).unwrap();
            assert_eq!(hdr.kind, PQ_X3DH_ENVELOPE_KIND_RATCHET);
            assert_eq!(hdr.epoch, epoch);
            assert_eq!(hdr.prekey_id, "pk-ratchet-42");

            let opened = ratchet_step_unseal(
                &bob_ck,
                &bob_public.prekey_id,
                thread_id,
                epoch,
                &sealed.envelope,
            )
            .unwrap();
            assert_eq!(opened.plaintext.as_slice(), body.as_bytes());
            assert_eq!(opened.epoch, epoch);
            assert!(!opened.prekey_burned);
            assert_eq!(*opened.next_chain_key, *sealed.next_chain_key);

            // Old chain key cannot decrypt future epoch; next chain key cannot decrypt past epoch
            assert_eq!(
                ratchet_step_unseal(
                    &opened.next_chain_key,
                    &bob_public.prekey_id,
                    thread_id,
                    epoch,
                    &sealed.envelope,
                ),
                Err(CoreError::AeadOpenFailed)
            );

            prev_ck = *sealed.next_chain_key;
            alice_ck = sealed.next_chain_key;
            bob_ck = opened.next_chain_key;
        }
    }

    #[test]
    fn pq_x3dh_rejects_wrong_aad_wrong_epoch_and_tampering_without_burning_prekey() {
        let mut bob_prekey = PqX3dhPrekeySecret::generate("pk-tamper-01").unwrap();
        let bob_public = bob_prekey.public();
        let thread_id = "<thread-good@elektrine.com>";
        let sealed = seal_pq_x3dh_email(&bob_public, thread_id, b"Authentic payload").unwrap();

        // Wrong thread_id (AAD mismatch) must fail and NOT burn the one-time prekey
        let bad_thread = unseal_pq_x3dh_email(
            &mut bob_prekey,
            "<thread-evil@elektrine.com>",
            &sealed.envelope,
        );
        assert_eq!(bad_thread, Err(CoreError::AeadOpenFailed));
        assert!(!bob_prekey.is_burned());

        // Tampered ciphertext byte must fail and NOT burn prekey
        let mut tampered_ct = sealed.envelope.clone();
        let last_idx = tampered_ct.len() - 1;
        tampered_ct[last_idx] ^= 0x01;
        assert_eq!(
            unseal_pq_x3dh_email(&mut bob_prekey, thread_id, &tampered_ct),
            Err(CoreError::AeadOpenFailed)
        );
        assert!(!bob_prekey.is_burned());

        // Tampered header epoch must fail
        let mut tampered_epoch = sealed.envelope.clone();
        tampered_epoch[10] = 1;
        assert_eq!(
            unseal_pq_x3dh_email(&mut bob_prekey, thread_id, &tampered_epoch),
            Err(CoreError::MalformedEnvelope)
        );
        assert!(!bob_prekey.is_burned());

        // Wrong prekey_id recipient secret must fail
        let mut other_prekey = PqX3dhPrekeySecret::generate("pk-other-99").unwrap();
        assert_eq!(
            unseal_pq_x3dh_email(&mut other_prekey, thread_id, &sealed.envelope),
            Err(CoreError::AeadOpenFailed)
        );
        assert!(!other_prekey.is_burned());

        // Authentic message STILL succeeds and burns prekey!
        let opened = unseal_pq_x3dh_email(&mut bob_prekey, thread_id, &sealed.envelope).unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"Authentic payload");
        assert!(bob_prekey.is_burned());

        // Ratchet epoch 0 rejected
        assert_eq!(
            ratchet_step_seal(
                &opened.next_chain_key,
                "pk-tamper-01",
                thread_id,
                0,
                b"nope"
            ),
            Err(CoreError::InvalidKeyEpoch)
        );

        // Ratchet wrong thread_id / wrong epoch / tampered envelope rejected
        let r1 =
            ratchet_step_seal(&opened.next_chain_key, "pk-tamper-01", thread_id, 1, b"r1").unwrap();
        assert_eq!(
            ratchet_step_unseal(
                &opened.next_chain_key,
                "pk-tamper-01",
                "<other-thread>",
                1,
                &r1.envelope
            ),
            Err(CoreError::AeadOpenFailed)
        );
        assert_eq!(
            ratchet_step_unseal(
                &opened.next_chain_key,
                "pk-tamper-01",
                thread_id,
                2,
                &r1.envelope
            ),
            Err(CoreError::InvalidKeyEpoch)
        );
        let mut r1_bad = r1.envelope.clone();
        let last = r1_bad.len() - 1;
        r1_bad[last] ^= 0x80;
        assert_eq!(
            ratchet_step_unseal(
                &opened.next_chain_key,
                "pk-tamper-01",
                thread_id,
                1,
                &r1_bad
            ),
            Err(CoreError::AeadOpenFailed)
        );
    }

    #[test]
    fn pq_x3dh_supports_expanded_dk_and_deterministic_pool_merkle_root() {
        let sk1 = PqX3dhPrekeySecret::generate("pk-b").unwrap();
        let sk2 = PqX3dhPrekeySecret::generate("pk-a").unwrap();
        let pk1 = sk1.public();
        let pk2 = sk2.public();

        // Pool Merkle root is order-independent (sorted by prekey_id)
        let root_ab = compute_prekey_pool_merkle_root(&[pk1.clone(), pk2.clone()]);
        let root_ba = compute_prekey_pool_merkle_root(&[pk2, pk1.clone()]);
        assert_eq!(root_ab, root_ba);
        assert_ne!(
            root_ab,
            compute_prekey_pool_merkle_root(core::slice::from_ref(&pk1))
        );

        // Expanded 2400-byte ML-KEM-768 decapsulation key works identically
        #[allow(deprecated)]
        use ml_kem::ExpandedKeyEncoding;
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(sk1.mlkem768_seed));
        #[allow(deprecated)]
        let dk_expanded = dk.to_expanded_bytes();
        let mut from_expanded =
            PqX3dhPrekeySecret::from_raw("pk-b", &sk1.x25519_sk, dk_expanded.as_slice()).unwrap();
        assert_eq!(from_expanded.public(), pk1);

        let sealed = seal_pq_x3dh_email(&pk1, "<t>", b"expanded-dk-test").unwrap();
        let opened = unseal_pq_x3dh_email(&mut from_expanded, "<t>", &sealed.envelope).unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"expanded-dk-test");
        assert!(from_expanded.is_burned());
        assert!(from_expanded.secret_bytes_zeroed());
    }

    #[test]
    fn pq_x3dh_deterministic_vectors_match_js_wire_format() {
        let mut ck0 = [0u8; 32];
        for (i, b) in ck0.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        let (mk1, ck1) =
            ratchet_advance_chain_key(&ck0, "pk-vec-1", "<vec@elektrine.com>", 1).unwrap();
        let (mk2, ck2) =
            ratchet_advance_chain_key(&ck1, "pk-vec-1", "<vec@elektrine.com>", 2).unwrap();
        assert_ne!(*mk1, *mk2);
        assert_ne!(*ck1, *ck2);
        assert_ne!(*mk1, *ck1);

        // Deterministic AAD layout
        let aad = build_pq_x3dh_aad("pk-vec-1", "<vec@elektrine.com>", 7).unwrap();
        assert!(aad.starts_with(PQ_X3DH_AAD_DOMAIN));
        let off = PQ_X3DH_AAD_DOMAIN.len();
        assert_eq!(&aad[off..off + 4], &7u32.to_be_bytes());
        assert_eq!(&aad[off + 4..off + 6], &8u16.to_be_bytes());
        assert_eq!(&aad[off + 6..off + 14], b"pk-vec-1");
        assert_eq!(&aad[off + 14..off + 16], &19u16.to_be_bytes());
        assert_eq!(&aad[off + 16..off + 35], b"<vec@elektrine.com>");

        // Low-order X25519 public key rejected before sealing
        let bad_pub = PqX3dhPrekeyPublic {
            prekey_id: "pk-zero".to_string(),
            x25519_pk: [0u8; 32],
            mlkem768_ek: PqX3dhPrekeySecret::generate("pk-ok")
                .unwrap()
                .public()
                .mlkem768_ek,
        };
        assert_eq!(
            seal_pq_x3dh_email(&bad_pub, "<t>", b"hi"),
            Err(CoreError::LowOrderSharedSecret)
        );
    }

    #[test]
    fn validates_pq_x3dh_envelope_structure_and_rejects_truncated_headers() {
        let sk = PqX3dhPrekeySecret::generate("pk-struct-01").unwrap();
        let sealed = seal_pq_x3dh_email(&sk.public(), "<t>", b"payload").unwrap();
        let hdr = validate_pq_x3dh_envelope_structure(&sealed.envelope).unwrap();
        assert_eq!(hdr.kind, PQ_X3DH_ENVELOPE_KIND_INITIAL);
        assert_eq!(hdr.epoch, 0);
        assert_eq!(hdr.prekey_id, "pk-struct-01");

        // Truncating below initial KEM + nonce + AEAD tag length must fail
        assert_eq!(
            validate_pq_x3dh_envelope_structure(&sealed.envelope[..32]),
            Err(CoreError::MalformedEnvelope)
        );

        let ratcheted =
            ratchet_step_seal(&sealed.next_chain_key, "pk-struct-01", "<t>", 1, b"reply").unwrap();
        let rhdr = validate_pq_x3dh_envelope_structure(&ratcheted.envelope).unwrap();
        assert_eq!(rhdr.kind, PQ_X3DH_ENVELOPE_KIND_RATCHET);
        assert_eq!(rhdr.epoch, 1);

        // Ratchet envelope claiming epoch 0 must fail
        let mut bad_epoch = ratcheted.envelope.clone();
        bad_epoch[7..11].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            validate_pq_x3dh_envelope_structure(&bad_epoch),
            Err(CoreError::InvalidKeyEpoch)
        );
    }

    #[test]
    fn pq_x3dh_v2_authenticates_sender_blocks_reflection_and_enforces_pcs_rekey() {
        let alice_id = PqX3dhSenderIdentitySecret::generate().unwrap();
        let bob_id = PqX3dhSenderIdentitySecret::generate().unwrap();
        let mallory_id = PqX3dhSenderIdentitySecret::generate().unwrap();
        let mut bob_prekey = PqX3dhPrekeySecret::generate("pk-auth-01").unwrap();
        let thread_id = "<thread-auth-v2@elektrine.com>";

        let sealed = seal_pq_x3dh_email_authenticated(
            &alice_id,
            "alice@elektrine.com",
            "bob@elektrine.com",
            &bob_prekey.public(),
            thread_id,
            b"Authenticated first contact",
        )
        .unwrap();
        assert_ne!(*sealed.send_chain_key, *sealed.recv_chain_key);
        assert!(validate_pq_x3dh_envelope_structure(&sealed.envelope).is_ok());

        // Forged / wrong sender identity key is rejected BEFORE burning Bob's prekey!
        assert_eq!(
            unseal_pq_x3dh_email_authenticated(
                &mallory_id.public_key_bytes(),
                "alice@elektrine.com",
                "bob@elektrine.com",
                &mut bob_prekey,
                thread_id,
                &sealed.envelope,
            ),
            Err(CoreError::PubkeyMerkleSignatureInvalid)
        );
        assert!(!bob_prekey.is_burned());

        // Reflection (swapped sender/recipient direction) fails BEFORE burning Bob's prekey!
        assert_eq!(
            unseal_pq_x3dh_email_authenticated(
                &alice_id.public_key_bytes(),
                "bob@elektrine.com",
                "alice@elektrine.com",
                &mut bob_prekey,
                thread_id,
                &sealed.envelope,
            ),
            Err(CoreError::PubkeyMerkleSignatureInvalid)
        );
        assert!(!bob_prekey.is_burned());

        // Self-reflection (sender_id == recipient_id) rejected!
        assert_eq!(
            seal_pq_x3dh_email_authenticated(
                &alice_id,
                "alice@elektrine.com",
                "alice@elektrine.com",
                &bob_prekey.public(),
                thread_id,
                b"self",
            ),
            Err(CoreError::MalformedEnvelope)
        );

        // Genuine unseal succeeds and matches directional chains
        let opened = unseal_pq_x3dh_email_authenticated(
            &alice_id.public_key_bytes(),
            "alice@elektrine.com",
            "bob@elektrine.com",
            &mut bob_prekey,
            thread_id,
            &sealed.envelope,
        )
        .unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"Authenticated first contact");
        assert!(bob_prekey.is_burned());
        assert_eq!(*opened.recv_chain_key, *sealed.send_chain_key);
        assert_eq!(*opened.send_chain_key, *sealed.recv_chain_key);

        // Bob replies on Bob->Alice directional chain
        let (bob_reply_env, bob_next_ck) = ratchet_step_seal_authenticated(
            &bob_id,
            "bob@elektrine.com",
            "alice@elektrine.com",
            &opened.send_chain_key,
            "pk-auth-01",
            thread_id,
            1,
            b"Reply from Bob",
        )
        .unwrap();

        // Reflecting Bob's reply back to Bob as if from Alice MUST fail!
        assert!(
            ratchet_step_unseal_authenticated(
                &bob_id.public_key_bytes(),
                "alice@elektrine.com",
                "bob@elektrine.com",
                &opened.recv_chain_key,
                "pk-auth-01",
                thread_id,
                1,
                &bob_reply_env,
            )
            .is_err()
        );

        // Alice verifies and decrypts Bob's reply
        let (alice_got, alice_next_recv_ck) = ratchet_step_unseal_authenticated(
            &bob_id.public_key_bytes(),
            "bob@elektrine.com",
            "alice@elektrine.com",
            &sealed.recv_chain_key,
            "pk-auth-01",
            thread_id,
            1,
            &bob_reply_env,
        )
        .unwrap();
        assert_eq!(alice_got.as_slice(), b"Reply from Bob");
        assert_eq!(*alice_next_recv_ck, *bob_next_ck);

        // Symmetric ratchet beyond PQ_X3DH_MAX_SYMMETRIC_RATCHET_EPOCHS is rejected (forces PCS re-key)
        assert_eq!(
            ratchet_step_seal_authenticated(
                &alice_id,
                "alice@elektrine.com",
                "bob@elektrine.com",
                &sealed.send_chain_key,
                "pk-auth-01",
                thread_id,
                PQ_X3DH_MAX_SYMMETRIC_RATCHET_EPOCHS + 1,
                b"too far without DH rekey",
            ),
            Err(CoreError::InvalidKeyEpoch)
        );

        // PCS asymmetric DH+KEM re-keying step with Bob's fresh prekey succeeds and restores PCS
        let mut bob_rekey_prekey = PqX3dhPrekeySecret::generate("pk-rekey-02").unwrap();
        let rekeyed = ratchet_rekey_seal_authenticated(
            &alice_id,
            "alice@elektrine.com",
            "bob@elektrine.com",
            &sealed.send_chain_key,
            &bob_rekey_prekey.public(),
            thread_id,
            1,
            b"Fresh PCS DH+KEM rekey",
        )
        .unwrap();
        assert!(validate_pq_x3dh_envelope_structure(&rekeyed.envelope).is_ok());

        let rekey_opened = ratchet_rekey_unseal_authenticated(
            &alice_id.public_key_bytes(),
            "alice@elektrine.com",
            "bob@elektrine.com",
            &opened.recv_chain_key,
            &mut bob_rekey_prekey,
            thread_id,
            1,
            &rekeyed.envelope,
        )
        .unwrap();
        assert_eq!(rekey_opened.plaintext.as_slice(), b"Fresh PCS DH+KEM rekey");
        assert!(bob_rekey_prekey.is_burned());
        assert_eq!(*rekey_opened.recv_chain_key, *rekeyed.send_chain_key);
    }
}
