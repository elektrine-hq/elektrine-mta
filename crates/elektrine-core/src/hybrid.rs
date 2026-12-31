use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use aes_gcm::aead::Aead;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use hkdf::Hkdf;
use kem::{Decapsulate, KeyExport};
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{B32, DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    BODY_BLOB_LEN, CAS_CHUNK_LEN, CAS_CHUNK_MAX_PAYLOAD_LEN, CAS_CHUNK_OVERHEAD, CHAT_FRAME_LEN,
    CoreError, HEADER_BLOB_LEN, HYBRID_ENVELOPE_OVERHEAD, HYBRID_PUBKEY_BUNDLE_LEN,
    MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN, MLKEM768_SEED_LEN, MVK_ENVELOPE_OVERHEAD,
    SUITE_CAS_STREAM_XCHACHA20, SUITE_HYBRID_X25519_MLKEM768_XCHACHA20,
    SUITE_MVK_XCHACHA20_POLY1305, X25519_KEY_LEN, XCHACHA_NONCE_LEN, fill_random,
    vault::{KeyEpoch, MasterVaultKey, VaultDomain},
    zeroize_with_fence,
};

#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublicKeyBundle {
    pub key_epoch: KeyEpoch,
    pub x25519_pk: [u8; X25519_KEY_LEN],
    pub mlkem768_ek: [u8; MLKEM768_EK_LEN],
    pub merkle_leaf_sig: [u8; 64],
}

impl fmt::Debug for HybridPublicKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPublicKeyBundle")
            .field("key_epoch", &self.key_epoch)
            .field(
                "fingerprint",
                &BASE32_NOPAD.encode(&self.fingerprint_blake3()[..10]),
            )
            .finish()
    }
}

impl HybridPublicKeyBundle {
    pub fn to_bytes(&self) -> [u8; HYBRID_PUBKEY_BUNDLE_LEN] {
        let mut out = [0u8; HYBRID_PUBKEY_BUNDLE_LEN];
        out[0] = self.key_epoch.as_u8();
        out[1..33].copy_from_slice(&self.x25519_pk);
        out[33..33 + MLKEM768_EK_LEN].copy_from_slice(&self.mlkem768_ek);
        out[33 + MLKEM768_EK_LEN..].copy_from_slice(&self.merkle_leaf_sig);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != HYBRID_PUBKEY_BUNDLE_LEN {
            return Err(CoreError::InvalidPublicKeyBundle);
        }
        let key_epoch = KeyEpoch::new(bytes[0])?;
        let mut x25519_pk = [0u8; X25519_KEY_LEN];
        x25519_pk.copy_from_slice(&bytes[1..33]);

        let mut mlkem768_ek = [0u8; MLKEM768_EK_LEN];
        mlkem768_ek.copy_from_slice(&bytes[33..33 + MLKEM768_EK_LEN]);

        let _validated_ek = EncapsulationKey::<MlKem768>::new((&mlkem768_ek).into())
            .map_err(|_| CoreError::InvalidPublicKeyBundle)?;

        let mut merkle_leaf_sig = [0u8; 64];
        merkle_leaf_sig.copy_from_slice(&bytes[33 + MLKEM768_EK_LEN..]);

        Ok(Self {
            key_epoch,
            x25519_pk,
            mlkem768_ek,
            merkle_leaf_sig,
        })
    }

    pub fn verify_merkle_leaf(&self, verifying_key: &VerifyingKey) -> Result<(), CoreError> {
        let digest =
            compute_pubkey_leaf_transcript(self.key_epoch, &self.x25519_pk, &self.mlkem768_ek);
        let sig = EdSignature::from_bytes(&self.merkle_leaf_sig);
        verifying_key
            .verify_strict(&digest, &sig)
            .map_err(|_| CoreError::PubkeyMerkleSignatureInvalid)
    }

    pub fn fingerprint_blake3(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"elektrine-pq-fingerprint-v1");
        hasher.update(&[self.key_epoch.as_u8()]);
        hasher.update(&self.x25519_pk);
        hasher.update(&self.mlkem768_ek);
        *hasher.finalize().as_bytes()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridSecretKeyBundle {
    #[zeroize(skip)]
    pub(crate) key_epoch: KeyEpoch,
    pub(crate) x25519_sk: [u8; X25519_KEY_LEN],
    pub(crate) mlkem768_seed: [u8; 64],
    pub(crate) mlkem768_dk_expanded: Vec<u8>,
    pub(crate) x25519_pk: [u8; X25519_KEY_LEN],
    pub(crate) mlkem768_ek: [u8; MLKEM768_EK_LEN],
}

impl HybridSecretKeyBundle {
    #[inline]
    pub const fn key_epoch(&self) -> KeyEpoch {
        self.key_epoch
    }

    #[inline]
    pub const fn x25519_public_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.x25519_pk
    }

    #[inline]
    pub const fn x25519_secret_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.x25519_sk
    }

    #[inline]
    pub const fn mlkem768_encapsulation_key(&self) -> &[u8; MLKEM768_EK_LEN] {
        &self.mlkem768_ek
    }

    pub fn export_mlkem768_dk_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.mlkem768_dk_expanded.len() == MLKEM768_DK_LEN {
            return Ok(Zeroizing::new(self.mlkem768_dk_expanded.clone()));
        }
        let seed: Seed = self.mlkem768_seed.into();
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
        #[allow(deprecated)]
        let mut encoded = dk.to_expanded_bytes();
        let out = Zeroizing::new(encoded.as_slice().to_vec());
        zeroize_with_fence(encoded.as_mut_slice());
        Ok(out)
    }

    pub fn from_raw_keys(
        key_epoch: KeyEpoch,
        x25519_sk_bytes: &[u8],
        mlkem768_sk_bytes: &[u8],
    ) -> Result<Self, CoreError> {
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
            let seed: Seed = seed_arr.into();
            let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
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
            key_epoch,
            x25519_sk,
            mlkem768_seed,
            mlkem768_dk_expanded,
            x25519_pk,
            mlkem768_ek,
        })
    }
}

impl fmt::Debug for HybridSecretKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSecretKeyBundle")
            .field("key_epoch", &self.key_epoch)
            .finish_non_exhaustive()
    }
}

pub(crate) fn compute_pubkey_leaf_transcript(
    epoch: KeyEpoch,
    x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem_ek: &[u8; MLKEM768_EK_LEN],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"elektrine-kt-merkle-leaf-v1");
    hasher.update(&[epoch.as_u8()]);
    hasher.update(x25519_pk);
    hasher.update(mlkem_ek);
    *hasher.finalize().as_bytes()
}

pub fn parse_kt_verifying_key_hex(raw_hex: &str) -> Result<VerifyingKey, CoreError> {
    let trimmed = raw_hex.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    let mut decoded = [0u8; 32];
    for (i, chunk) in clean.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or(CoreError::InvalidPublicKeyBundle)? as u8;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or(CoreError::InvalidPublicKeyBundle)? as u8;
        decoded[i] = (hi << 4) | lo;
    }
    VerifyingKey::from_bytes(&decoded).map_err(|_| CoreError::InvalidPublicKeyBundle)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KtFreshnessWindow {
    pub now_ms: u64,
    pub max_past_age_ms: u64,
    pub max_future_skew_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedKtProof {
    pub tree_size: u64,
    pub head_timestamp_ms: u64,
    pub leaf_timestamp_ms: u64,
    pub leaf_epoch: Option<u8>,
    pub position: u64,
}

impl VerifiedKtProof {
    /// Returns the authenticated key epoch committed by the KT leaf:
    /// v2 leaves explicitly commit `leaf_epoch`, while legacy v1 leaves
    /// authenticate only epoch `1`.
    #[inline]
    pub const fn authenticated_epoch(&self) -> u8 {
        match self.leaf_epoch {
            Some(ep) => ep,
            None => 1,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_kt_head_and_merkle_path(
    pinned_kt_key: &VerifyingKey,
    freshness: Option<KtFreshnessWindow>,
    tree_size: u64,
    head_root: &[u8; 32],
    head_timestamp: u64,
    head_signature: &[u8; 64],
    leaf: &[u8],
    position: u64,
    audit_path: &[[u8; 32]],
    leaf_timestamp_ms: u64,
    leaf_epoch: Option<u8>,
) -> Result<VerifiedKtProof, CoreError> {
    if tree_size == 0 || position >= tree_size {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }

    if let Some(window) = freshness
        && (head_timestamp == 0
            || window.now_ms.saturating_sub(head_timestamp) > window.max_past_age_ms
            || head_timestamp.saturating_sub(window.now_ms) > window.max_future_skew_ms
            || leaf_timestamp_ms > head_timestamp.saturating_add(window.max_future_skew_ms))
    {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }

    let mut msg = Vec::with_capacity(20 + 8 + 32 + 8);
    msg.extend_from_slice(b"elektrine-kt-head-v1");
    msg.extend_from_slice(&tree_size.to_be_bytes());
    msg.extend_from_slice(head_root);
    msg.extend_from_slice(&head_timestamp.to_be_bytes());

    let sig = EdSignature::from_bytes(head_signature);
    pinned_kt_key
        .verify_strict(&msg, &sig)
        .map_err(|_| CoreError::PubkeyMerkleSignatureInvalid)?;

    let mut leaf_hasher = Sha256::new();
    leaf_hasher.update([0x00u8]);
    leaf_hasher.update(leaf);
    let mut hash: [u8; 32] = leaf_hasher.finalize().into();

    let mut fn_val = position;
    let mut sn_val = tree_size - 1;
    for sibling in audit_path {
        if sn_val == 0 {
            return Err(CoreError::PubkeyMerkleSignatureInvalid);
        }
        let mut node_hasher = Sha256::new();
        node_hasher.update([0x01u8]);
        if (fn_val & 1) == 1 || fn_val == sn_val {
            node_hasher.update(sibling);
            node_hasher.update(hash);
            while (fn_val & 1) == 0 && fn_val != 0 {
                fn_val >>= 1;
                sn_val >>= 1;
            }
        } else {
            node_hasher.update(hash);
            node_hasher.update(sibling);
        }
        hash = node_hasher.finalize().into();
        fn_val >>= 1;
        sn_val >>= 1;
    }

    if sn_val != 0 || &hash != head_root {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    Ok(VerifiedKtProof {
        tree_size,
        head_timestamp_ms: head_timestamp,
        leaf_timestamp_ms,
        leaf_epoch,
        position,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn verify_kt_inclusion_proof_checked(
    pinned_kt_key: &VerifyingKey,
    email: &str,
    expected_kind: u8,
    expected_fp_bytes: &[u8],
    expected_epoch: Option<u8>,
    freshness: Option<KtFreshnessWindow>,
    tree_size: u64,
    head_root: &[u8; 32],
    head_timestamp: u64,
    head_signature: &[u8; 64],
    leaf: &[u8],
    position: u64,
    audit_path: &[[u8; 32]],
) -> Result<VerifiedKtProof, CoreError> {
    if leaf.is_empty() {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    let version = leaf[0];
    let (addr_slice, kind_byte, leaf_epoch, fp_slice, ts_slice) = match version {
        1 => {
            if leaf.len() < 1 + 32 + 1 + 1 + 8 {
                return Err(CoreError::PubkeyMerkleSignatureInvalid);
            }
            let fp_len = leaf[34] as usize;
            if leaf.len() != 35 + fp_len + 8 {
                return Err(CoreError::PubkeyMerkleSignatureInvalid);
            }
            (
                &leaf[1..33],
                leaf[33],
                None,
                &leaf[35..35 + fp_len],
                &leaf[35 + fp_len..35 + fp_len + 8],
            )
        }
        2 => {
            if leaf.len() < 1 + 32 + 1 + 1 + 1 + 8 {
                return Err(CoreError::PubkeyMerkleSignatureInvalid);
            }
            let epoch_byte = leaf[34];
            if epoch_byte == 0 {
                return Err(CoreError::PubkeyMerkleSignatureInvalid);
            }
            let fp_len = leaf[35] as usize;
            if leaf.len() != 36 + fp_len + 8 {
                return Err(CoreError::PubkeyMerkleSignatureInvalid);
            }
            (
                &leaf[1..33],
                leaf[33],
                Some(epoch_byte),
                &leaf[36..36 + fp_len],
                &leaf[36 + fp_len..36 + fp_len + 8],
            )
        }
        _ => return Err(CoreError::PubkeyMerkleSignatureInvalid),
    };

    let normalized_email = email.trim().to_ascii_lowercase();
    let mut addr_hasher = Sha256::new();
    addr_hasher.update(b"elektrine-kt:");
    addr_hasher.update(normalized_email.as_bytes());
    let expected_addr_hash: [u8; 32] = addr_hasher.finalize().into();
    if addr_slice != expected_addr_hash {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    if kind_byte != expected_kind {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    if fp_slice != expected_fp_bytes {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    let effective_leaf_epoch = leaf_epoch.unwrap_or(1);
    if let Some(expected_ep) = expected_epoch
        && effective_leaf_epoch != expected_ep
    {
        return Err(CoreError::EpochMismatch {
            expected: expected_ep,
            actual: effective_leaf_epoch,
        });
    }

    let mut ts_arr = [0u8; 8];
    ts_arr.copy_from_slice(ts_slice);
    let leaf_timestamp_ms = u64::from_be_bytes(ts_arr);

    verify_kt_head_and_merkle_path(
        pinned_kt_key,
        freshness,
        tree_size,
        head_root,
        head_timestamp,
        head_signature,
        leaf,
        position,
        audit_path,
        leaf_timestamp_ms,
        leaf_epoch,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_kt_vrf_inclusion_proof(
    pinned_kt_key: &VerifyingKey,
    vrf_public_key: &[u8; 32],
    vrf_signature: &[u8; 64],
    vrf_proof: &[u8; crate::kt_vrf::KT_VRF_PROOF_LEN],
    email: &str,
    expected_kind: u8,
    expected_fp_bytes: &[u8],
    freshness: Option<KtFreshnessWindow>,
    tree_size: u64,
    head_root: &[u8; 32],
    head_timestamp: u64,
    head_signature: &[u8; 64],
    leaf: &[u8],
    position: u64,
    audit_path: &[[u8; 32]],
) -> Result<VerifiedKtProof, CoreError> {
    crate::kt_vrf::verify_kt_vrf_key_endorsement(pinned_kt_key, vrf_public_key, vrf_signature)?;

    if leaf.len() != 1 + 32 + 1 + 1 + 32 + 8
        || leaf[0] != 3
        || leaf[33] != expected_kind
        || leaf[34] != 32
    {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }

    let vrf_index = crate::kt_vrf::r255_vrf_verify(vrf_public_key, email, vrf_proof)?;
    if leaf[1..33] != vrf_index {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    let expected_commitment =
        crate::kt_vrf::kt_vrf_key_commitment(&vrf_index, expected_kind, expected_fp_bytes);
    if leaf[35..67] != expected_commitment {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }

    let mut ts_arr = [0u8; 8];
    ts_arr.copy_from_slice(&leaf[67..75]);
    let leaf_timestamp_ms = u64::from_be_bytes(ts_arr);

    verify_kt_head_and_merkle_path(
        pinned_kt_key,
        freshness,
        tree_size,
        head_root,
        head_timestamp,
        head_signature,
        leaf,
        position,
        audit_path,
        leaf_timestamp_ms,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_kt_inclusion_proof(
    pinned_kt_key: &VerifyingKey,
    email: &str,
    expected_kind: u8,
    expected_fp_bytes: &[u8],
    tree_size: u64,
    head_root: &[u8; 32],
    head_timestamp: u64,
    head_signature: &[u8; 64],
    leaf: &[u8],
    position: u64,
    audit_path: &[[u8; 32]],
) -> Result<(), CoreError> {
    verify_kt_inclusion_proof_checked(
        pinned_kt_key,
        email,
        expected_kind,
        expected_fp_bytes,
        None,
        None,
        tree_size,
        head_root,
        head_timestamp,
        head_signature,
        leaf,
        position,
        audit_path,
    )
    .map(|_| ())
}

pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

#[derive(Clone, PartialEq, Eq)]
pub struct HeaderBlob([u8; HEADER_BLOB_LEN]);

impl HeaderBlob {
    pub const fn from_array(bytes: [u8; HEADER_BLOB_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CoreError> {
        if slice.len() != HEADER_BLOB_LEN {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut arr = [0u8; HEADER_BLOB_LEN];
        arr.copy_from_slice(slice);
        Ok(Self(arr))
    }

    #[inline]
    pub fn key_epoch(&self) -> Result<KeyEpoch, CoreError> {
        KeyEpoch::new(self.0[0])
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; HEADER_BLOB_LEN] {
        &self.0
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct BodyBlob(Box<[u8; BODY_BLOB_LEN]>);

impl BodyBlob {
    pub fn from_boxed(bytes: Box<[u8; BODY_BLOB_LEN]>) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CoreError> {
        if slice.len() != BODY_BLOB_LEN {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut boxed = Box::new([0u8; BODY_BLOB_LEN]);
        boxed.copy_from_slice(slice);
        Ok(Self(boxed))
    }

    #[inline]
    pub fn key_epoch(&self) -> Result<KeyEpoch, CoreError> {
        KeyEpoch::new(self.0[0])
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; BODY_BLOB_LEN] {
        &self.0
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ChatFrame([u8; CHAT_FRAME_LEN]);

impl ChatFrame {
    pub const fn from_array(bytes: [u8; CHAT_FRAME_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CoreError> {
        if slice.len() != CHAT_FRAME_LEN {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut arr = [0u8; CHAT_FRAME_LEN];
        arr.copy_from_slice(slice);
        Ok(Self(arr))
    }

    #[inline]
    pub fn key_epoch(&self) -> Result<KeyEpoch, CoreError> {
        KeyEpoch::new(self.0[0])
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; CHAT_FRAME_LEN] {
        &self.0
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CasChunk(Box<[u8; CAS_CHUNK_LEN]>);

impl CasChunk {
    pub fn zeroed() -> Self {
        Self(
            vec![0u8; CAS_CHUNK_LEN]
                .into_boxed_slice()
                .try_into()
                .expect("exact 1 MiB"),
        )
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CoreError> {
        if slice.len() != CAS_CHUNK_LEN {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut chunk = Self::zeroed();
        chunk.0.copy_from_slice(slice);
        Ok(chunk)
    }

    #[inline]
    pub fn key_epoch(&self) -> Result<KeyEpoch, CoreError> {
        KeyEpoch::new(self.0[0])
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; CAS_CHUNK_LEN] {
        &self.0
    }

    #[inline]
    pub fn as_mut_bytes(&mut self) -> &mut [u8; CAS_CHUNK_LEN] {
        &mut self.0
    }

    pub fn ciphertext_blake3(&self) -> [u8; 32] {
        *blake3::hash(&self.0[..]).as_bytes()
    }
}

type HybridKemEncap = (
    [u8; X25519_KEY_LEN],
    [u8; MLKEM768_CT_LEN],
    Zeroizing<[u8; 32]>,
);

pub(crate) fn encapsulate_hybrid_pq(
    recipient: &HybridPublicKeyBundle,
) -> Result<HybridKemEncap, CoreError> {
    let mut esk_bytes = [0u8; 32];
    fill_random(&mut esk_bytes)?;
    let esk = X25519Secret::from(esk_bytes);
    zeroize_with_fence(&mut esk_bytes);
    let epk = X25519PublicKey::from(&esk);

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
    fill_random(m_rand.as_mut_slice())?;
    let (ct_mlkem, mut ss_mlkem) = ek.encapsulate_deterministic(&m_rand);
    zeroize_with_fence(m_rand.as_mut_slice());

    let mut ct_bytes = [0u8; MLKEM768_CT_LEN];
    ct_bytes.copy_from_slice(ct_mlkem.as_slice());

    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(ss_mlkem.as_slice());
    ikm[32..64].copy_from_slice(&ss_x_bytes);
    zeroize_with_fence(ss_mlkem.as_mut_slice());
    zeroize_with_fence(&mut ss_x_bytes);

    let derived = derive_hybrid_combiner_key(
        recipient.key_epoch,
        &ikm,
        epk.as_bytes(),
        &recipient.x25519_pk,
        &ct_bytes,
        &recipient.mlkem768_ek,
    );
    zeroize_with_fence(&mut ikm);

    Ok((*epk.as_bytes(), ct_bytes, derived))
}

pub(crate) fn decapsulate_hybrid_pq(
    secret: &HybridSecretKeyBundle,
    epk_bytes: &[u8; X25519_KEY_LEN],
    ct_bytes: &[u8; MLKEM768_CT_LEN],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let sk_x = X25519Secret::from(secret.x25519_sk);
    let epk = X25519PublicKey::from(*epk_bytes);
    let ss_x25519 = sk_x.diffie_hellman(&epk);
    let mut ss_x_bytes = *ss_x25519.as_bytes();
    if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
        zeroize_with_fence(&mut ss_x_bytes);
        return Err(CoreError::LowOrderSharedSecret);
    }

    let dk = if secret.mlkem768_dk_expanded.len() == MLKEM768_DK_LEN {
        let mut dk_arr = Zeroizing::new([0u8; MLKEM768_DK_LEN]);
        dk_arr.copy_from_slice(&secret.mlkem768_dk_expanded);
        #[allow(deprecated)]
        DecapsulationKey::<MlKem768>::from_expanded((&*dk_arr).into()).map_err(|_| {
            zeroize_with_fence(&mut ss_x_bytes);
            CoreError::InvalidPublicKeyBundle
        })?
    } else {
        let seed: Seed = secret.mlkem768_seed.into();
        DecapsulationKey::<MlKem768>::from_seed(seed)
    };
    let ct_arr: &ml_kem::Ciphertext<MlKem768> = ct_bytes.into();
    let mut ss_mlkem = dk.decapsulate(ct_arr);

    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(ss_mlkem.as_slice());
    ikm[32..64].copy_from_slice(&ss_x_bytes);
    zeroize_with_fence(ss_mlkem.as_mut_slice());
    zeroize_with_fence(&mut ss_x_bytes);

    let derived = derive_hybrid_combiner_key(
        secret.key_epoch,
        &ikm,
        epk_bytes,
        &secret.x25519_pk,
        ct_bytes,
        &secret.mlkem768_ek,
    );
    zeroize_with_fence(&mut ikm);
    Ok(derived)
}

pub(crate) fn derive_hybrid_combiner_key(
    epoch: KeyEpoch,
    ikm: &[u8; 64],
    epk_x25519: &[u8; X25519_KEY_LEN],
    pk_x25519: &[u8; X25519_KEY_LEN],
    ct_mlkem: &[u8; MLKEM768_CT_LEN],
    ek_mlkem: &[u8; MLKEM768_EK_LEN],
) -> Zeroizing<[u8; 32]> {
    let ct_hash = Sha256::digest(ct_mlkem);
    let ek_hash = Sha256::digest(ek_mlkem);

    let mut info = [0u8; 19 + 1 + 32 + 32 + 32 + 32];
    info[0..19].copy_from_slice(b"elektrine-pqkem-v1|");
    info[19] = epoch.as_u8();
    info[20..52].copy_from_slice(epk_x25519);
    info[52..84].copy_from_slice(pk_x25519);
    info[84..116].copy_from_slice(ct_hash.as_slice());
    info[116..148].copy_from_slice(ek_hash.as_slice());

    let hk = Hkdf::<Sha256>::new(Some(b"elektrine-xwing-combiner-salt"), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *out)
        .expect("32-byte HKDF-SHA256 output is always valid");
    zeroize_with_fence(&mut info);
    out
}

pub(crate) fn seal_uniform_hybrid_into(
    recipient: &HybridPublicKeyBundle,
    plaintext: &[u8],
    aad: &[u8],
    out_blob: &mut [u8],
) -> Result<(), CoreError> {
    let total_len = out_blob.len();
    if total_len <= HYBRID_ENVELOPE_OVERHEAD + 4 {
        return Err(CoreError::MalformedEnvelope);
    }
    let padded_plain_len = total_len - HYBRID_ENVELOPE_OVERHEAD;
    let max_payload = padded_plain_len - 4;
    if plaintext.len() > max_payload {
        return Err(CoreError::PayloadTooLarge {
            len: plaintext.len(),
            max: max_payload,
        });
    }

    let (epk, ct_mlkem, mut aead_key) = encapsulate_hybrid_pq(recipient)?;
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    fill_random(&mut nonce)?;

    let mut frame = Zeroizing::new(vec![0u8; padded_plain_len]);
    let len_be = (plaintext.len() as u32).to_be_bytes();
    frame[0..4].copy_from_slice(&len_be);
    frame[4..4 + plaintext.len()].copy_from_slice(plaintext);

    let header_prefix_len = 1 + 1 + X25519_KEY_LEN + MLKEM768_CT_LEN + XCHACHA_NONCE_LEN;
    out_blob[0] = recipient.key_epoch.as_u8();
    out_blob[1] = SUITE_HYBRID_X25519_MLKEM768_XCHACHA20;
    out_blob[2..34].copy_from_slice(&epk);
    out_blob[34..34 + MLKEM768_CT_LEN].copy_from_slice(&ct_mlkem);
    out_blob[34 + MLKEM768_CT_LEN..header_prefix_len].copy_from_slice(&nonce);

    let mut full_aad = Vec::with_capacity(header_prefix_len + 4 + aad.len());
    full_aad.extend_from_slice(&out_blob[..header_prefix_len]);
    full_aad.extend_from_slice(&(total_len as u32).to_be_bytes());
    full_aad.extend_from_slice(aad);

    let cipher = XChaCha20Poly1305::new((&*aead_key).into());
    let seal_res = cipher.encrypt(
        (&nonce).into(),
        chacha20poly1305::aead::Payload {
            msg: &frame,
            aad: &full_aad,
        },
    );

    zeroize_with_fence(&mut *aead_key);
    zeroize_with_fence(&mut *frame);
    zeroize_with_fence(&mut nonce);
    zeroize_with_fence(&mut full_aad);

    let ciphertext = seal_res.map_err(|_| CoreError::AeadSealFailed)?;
    out_blob[header_prefix_len..].copy_from_slice(&ciphertext);
    Ok(())
}

pub(crate) fn unseal_uniform_hybrid_from(
    secret: &HybridSecretKeyBundle,
    blob: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    unseal_uniform_hybrid_from_with_ctx(secret, blob, aad, None)
}

pub(crate) fn unseal_uniform_hybrid_from_with_ctx(
    secret: &HybridSecretKeyBundle,
    blob: &[u8],
    aad: &[u8],
    expected_ctx_tag: Option<&[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let total_len = blob.len();
    if total_len <= HYBRID_ENVELOPE_OVERHEAD + 4 {
        return Err(CoreError::MalformedEnvelope);
    }
    let blob_epoch = KeyEpoch::new(blob[0])?;
    if blob_epoch != secret.key_epoch {
        return Err(CoreError::EpochMismatch {
            expected: secret.key_epoch.as_u8(),
            actual: blob_epoch.as_u8(),
        });
    }
    if blob[1] != SUITE_HYBRID_X25519_MLKEM768_XCHACHA20 {
        return Err(CoreError::UnsupportedSuite(blob[1]));
    }

    let header_prefix_len = 1 + 1 + X25519_KEY_LEN + MLKEM768_CT_LEN + XCHACHA_NONCE_LEN;
    let mut epk = [0u8; X25519_KEY_LEN];
    epk.copy_from_slice(&blob[2..34]);
    let mut ct_mlkem = [0u8; MLKEM768_CT_LEN];
    ct_mlkem.copy_from_slice(&blob[34..34 + MLKEM768_CT_LEN]);
    let mut nonce_raw = [0u8; XCHACHA_NONCE_LEN];
    nonce_raw.copy_from_slice(&blob[34 + MLKEM768_CT_LEN..header_prefix_len]);
    let nonce = XNonce::from(nonce_raw);

    let mut aead_key = decapsulate_hybrid_pq(secret, &epk, &ct_mlkem)?;

    let mut full_aad = Vec::with_capacity(header_prefix_len + 4 + aad.len());
    full_aad.extend_from_slice(&blob[..header_prefix_len]);
    full_aad.extend_from_slice(&(total_len as u32).to_be_bytes());
    full_aad.extend_from_slice(aad);

    if let Some(expected_ctx) = expected_ctx_tag {
        let raw_tag = &blob[total_len - crate::AEAD_TAG_LEN..];
        let mut raw_tag_arr = [0u8; crate::AEAD_TAG_LEN];
        raw_tag_arr.copy_from_slice(raw_tag);
        if crate::ctx_aead::verify_ctx_cmt4_tag(
            &aead_key,
            &nonce_raw,
            &full_aad,
            &raw_tag_arr,
            expected_ctx,
        )
        .is_err()
        {
            zeroize_with_fence(&mut *aead_key);
            zeroize_with_fence(&mut full_aad);
            return Err(CoreError::AeadOpenFailed);
        }
    }

    let cipher = XChaCha20Poly1305::new((&*aead_key).into());
    let open_res = cipher.decrypt(
        &nonce,
        chacha20poly1305::aead::Payload {
            msg: &blob[header_prefix_len..],
            aad: &full_aad,
        },
    );

    zeroize_with_fence(&mut *aead_key);
    zeroize_with_fence(&mut full_aad);

    let mut frame = Zeroizing::new(open_res.map_err(|_| CoreError::AeadOpenFailed)?);
    let max_payload = frame.len() - 4;
    let payload_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if payload_len > max_payload {
        zeroize_with_fence(&mut *frame);
        return Err(CoreError::MalformedEnvelope);
    }

    let mut pad_acc = 0u8;
    for &b in &frame[4 + payload_len..] {
        pad_acc |= b;
    }
    if bool::from(!pad_acc.ct_eq(&0u8)) {
        zeroize_with_fence(&mut *frame);
        return Err(CoreError::MalformedEnvelope);
    }

    let out = Zeroizing::new(frame[4..4 + payload_len].to_vec());
    zeroize_with_fence(&mut *frame);
    Ok(out)
}

#[inline]
pub fn build_airlock_row_aad(
    account_uuid: &[u8; 16],
    blob_id: &[u8; 16],
    blob_type: i16,
) -> [u8; 34] {
    let mut row_aad = [0u8; 34];
    row_aad[0..16].copy_from_slice(account_uuid);
    row_aad[16..32].copy_from_slice(blob_id);
    row_aad[32..34].copy_from_slice(&blob_type.to_be_bytes());
    row_aad
}

pub fn seal_header_blob_hybrid(
    recipient: &HybridPublicKeyBundle,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<HeaderBlob, CoreError> {
    let mut out = [0u8; HEADER_BLOB_LEN];
    seal_uniform_hybrid_into(recipient, plaintext, aad, &mut out)?;
    Ok(HeaderBlob(out))
}

pub fn unseal_header_blob_hybrid(
    secret: &HybridSecretKeyBundle,
    blob: &HeaderBlob,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    unseal_uniform_hybrid_from(secret, &blob.0, aad)
}

pub fn seal_body_blob_hybrid(
    recipient: &HybridPublicKeyBundle,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<BodyBlob, CoreError> {
    let mut boxed: Box<[u8; BODY_BLOB_LEN]> = vec![0u8; BODY_BLOB_LEN]
        .into_boxed_slice()
        .try_into()
        .expect("exact 64 KiB");
    seal_uniform_hybrid_into(recipient, plaintext, aad, &mut boxed[..])?;
    Ok(BodyBlob(boxed))
}

pub fn unseal_body_blob_hybrid(
    secret: &HybridSecretKeyBundle,
    blob: &BodyBlob,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    unseal_uniform_hybrid_from(secret, &blob.0[..], aad)
}

pub fn seal_chat_frame_hybrid(
    recipient: &HybridPublicKeyBundle,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<ChatFrame, CoreError> {
    let mut out = [0u8; CHAT_FRAME_LEN];
    seal_uniform_hybrid_into(recipient, plaintext, aad, &mut out)?;
    Ok(ChatFrame(out))
}

pub fn unseal_chat_frame_hybrid(
    secret: &HybridSecretKeyBundle,
    frame: &ChatFrame,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    unseal_uniform_hybrid_from(secret, &frame.0, aad)
}

pub(crate) fn seal_uniform_mvk_into(
    mvk: &MasterVaultKey,
    domain: VaultDomain,
    epoch: KeyEpoch,
    plaintext: &[u8],
    aad: &[u8],
    out_blob: &mut [u8],
) -> Result<(), CoreError> {
    let total_len = out_blob.len();
    let padded_plain_len = total_len - MVK_ENVELOPE_OVERHEAD;
    let max_payload = padded_plain_len - 4;
    if plaintext.len() > max_payload {
        return Err(CoreError::PayloadTooLarge {
            len: plaintext.len(),
            max: max_payload,
        });
    }

    let mut subkey = mvk.derive_epoch_symmetric_key(domain, epoch);
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    fill_random(&mut nonce)?;
    let mut salt_ctx = [0u8; 22];
    fill_random(&mut salt_ctx)?;

    out_blob[0] = epoch.as_u8();
    out_blob[1] = SUITE_MVK_XCHACHA20_POLY1305;
    out_blob[2..24].copy_from_slice(&salt_ctx);
    out_blob[24..48].copy_from_slice(&nonce);

    let mut frame = Zeroizing::new(vec![0u8; padded_plain_len]);
    frame[0..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    frame[4..4 + plaintext.len()].copy_from_slice(plaintext);

    let mut full_aad = Vec::with_capacity(48 + aad.len());
    full_aad.extend_from_slice(&out_blob[..48]);
    full_aad.extend_from_slice(aad);

    let cipher = XChaCha20Poly1305::new(subkey.as_bytes().into());
    let seal_res = cipher.encrypt(
        (&nonce).into(),
        chacha20poly1305::aead::Payload {
            msg: &frame,
            aad: &full_aad,
        },
    );

    zeroize_with_fence(&mut subkey);
    zeroize_with_fence(&mut *frame);
    zeroize_with_fence(&mut nonce);
    zeroize_with_fence(&mut salt_ctx);
    zeroize_with_fence(&mut full_aad);

    let ciphertext = seal_res.map_err(|_| CoreError::AeadSealFailed)?;
    out_blob[48..].copy_from_slice(&ciphertext);
    Ok(())
}

pub(crate) fn unseal_uniform_mvk_from(
    mvk: &MasterVaultKey,
    domain: VaultDomain,
    blob: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if blob.len() <= MVK_ENVELOPE_OVERHEAD + 4 {
        return Err(CoreError::MalformedEnvelope);
    }
    let epoch = KeyEpoch::new(blob[0])?;
    if blob[1] != SUITE_MVK_XCHACHA20_POLY1305 {
        return Err(CoreError::UnsupportedSuite(blob[1]));
    }

    let mut subkey = mvk.derive_epoch_symmetric_key(domain, epoch);
    let nonce = XNonce::try_from(&blob[24..48]).map_err(|_| CoreError::MalformedEnvelope)?;

    let mut full_aad = Vec::with_capacity(48 + aad.len());
    full_aad.extend_from_slice(&blob[..48]);
    full_aad.extend_from_slice(aad);

    let cipher = XChaCha20Poly1305::new(subkey.as_bytes().into());
    let open_res = cipher.decrypt(
        &nonce,
        chacha20poly1305::aead::Payload {
            msg: &blob[48..],
            aad: &full_aad,
        },
    );

    zeroize_with_fence(&mut subkey);
    zeroize_with_fence(&mut full_aad);

    let mut frame = Zeroizing::new(open_res.map_err(|_| CoreError::AeadOpenFailed)?);
    let payload_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if payload_len > frame.len() - 4 {
        zeroize_with_fence(&mut *frame);
        return Err(CoreError::MalformedEnvelope);
    }

    let mut pad_acc = 0u8;
    for &b in &frame[4 + payload_len..] {
        pad_acc |= b;
    }
    if bool::from(!pad_acc.ct_eq(&0u8)) {
        zeroize_with_fence(&mut *frame);
        return Err(CoreError::MalformedEnvelope);
    }

    let out = Zeroizing::new(frame[4..4 + payload_len].to_vec());
    zeroize_with_fence(&mut *frame);
    Ok(out)
}

pub fn seal_header_blob_mvk(
    mvk: &MasterVaultKey,
    domain: VaultDomain,
    epoch: KeyEpoch,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<HeaderBlob, CoreError> {
    let mut out = [0u8; HEADER_BLOB_LEN];
    seal_uniform_mvk_into(mvk, domain, epoch, plaintext, aad, &mut out)?;
    Ok(HeaderBlob(out))
}

pub fn unseal_header_blob_mvk(
    mvk: &MasterVaultKey,
    domain: VaultDomain,
    blob: &HeaderBlob,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    unseal_uniform_mvk_from(mvk, domain, &blob.0, aad)
}

pub fn seal_body_blob_mvk(
    mvk: &MasterVaultKey,
    domain: VaultDomain,
    epoch: KeyEpoch,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<BodyBlob, CoreError> {
    let mut boxed: Box<[u8; BODY_BLOB_LEN]> = vec![0u8; BODY_BLOB_LEN]
        .into_boxed_slice()
        .try_into()
        .expect("exact 64 KiB");
    seal_uniform_mvk_into(mvk, domain, epoch, plaintext, aad, &mut boxed[..])?;
    Ok(BodyBlob(boxed))
}

pub fn unseal_body_blob_mvk(
    mvk: &MasterVaultKey,
    domain: VaultDomain,
    blob: &BodyBlob,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    unseal_uniform_mvk_from(mvk, domain, &blob.0[..], aad)
}

pub fn derive_cas_chunk_key(cas_master_seed: &[u8; 32], chunk_index: u32) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(b"elektrine-cas-chunk-salt-v1"), cas_master_seed);
    let mut info = [0u8; 22];
    info[0..18].copy_from_slice(b"cas-chunk-cek-idx:");
    info[18..22].copy_from_slice(&chunk_index.to_be_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *key)
        .expect("32-byte HKDF-SHA256 output is always valid");
    zeroize_with_fence(&mut info);
    key
}

#[allow(clippy::too_many_arguments)]
pub fn seal_cas_chunk_into(
    epoch: KeyEpoch,
    cas_master_seed: &[u8; 32],
    account_uuid: &[u8; 16],
    chunk_id: &[u8; 16],
    chunk_index: u32,
    plaintext_window: &[u8],
    scratch_frame_buf: &mut [u8],
    out_chunk: &mut CasChunk,
) -> Result<(), CoreError> {
    if plaintext_window.len() > CAS_CHUNK_MAX_PAYLOAD_LEN {
        return Err(CoreError::PayloadTooLarge {
            len: plaintext_window.len(),
            max: CAS_CHUNK_MAX_PAYLOAD_LEN,
        });
    }
    let frame_len = CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD;
    if scratch_frame_buf.len() < frame_len {
        return Err(CoreError::MalformedEnvelope);
    }

    let mut cek = derive_cas_chunk_key(cas_master_seed, chunk_index);
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    fill_random(&mut nonce)?;

    let frame = &mut scratch_frame_buf[..frame_len];
    frame.fill(0);
    frame[0..4].copy_from_slice(&(plaintext_window.len() as u32).to_be_bytes());
    frame[4..4 + plaintext_window.len()].copy_from_slice(plaintext_window);

    let raw_out = out_chunk.as_mut_bytes();
    raw_out[0] = epoch.as_u8();
    raw_out[1] = SUITE_CAS_STREAM_XCHACHA20;
    raw_out[2..6].copy_from_slice(&chunk_index.to_be_bytes());
    raw_out[6..30].copy_from_slice(&nonce);

    let mut aad = [0u8; 30 + 16 + 16];
    aad[0..30].copy_from_slice(&raw_out[0..30]);
    aad[30..46].copy_from_slice(account_uuid);
    aad[46..62].copy_from_slice(chunk_id);

    let cipher = XChaCha20Poly1305::new((&*cek).into());
    let seal_res = cipher.encrypt(
        (&nonce).into(),
        chacha20poly1305::aead::Payload {
            msg: frame,
            aad: &aad,
        },
    );

    zeroize_with_fence(&mut *cek);
    zeroize_with_fence(frame);
    zeroize_with_fence(&mut nonce);
    zeroize_with_fence(&mut aad);

    let ciphertext = seal_res.map_err(|_| CoreError::AeadSealFailed)?;
    raw_out[30..].copy_from_slice(&ciphertext);
    Ok(())
}

pub fn unseal_cas_chunk(
    cas_master_seed: &[u8; 32],
    account_uuid: &[u8; 16],
    chunk_id: &[u8; 16],
    expected_chunk_index: u32,
    chunk: &CasChunk,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let raw = chunk.as_bytes();
    let _epoch = KeyEpoch::new(raw[0])?;
    if raw[1] != SUITE_CAS_STREAM_XCHACHA20 {
        return Err(CoreError::UnsupportedSuite(raw[1]));
    }
    let stored_idx = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
    if stored_idx != expected_chunk_index {
        return Err(CoreError::AeadOpenFailed);
    }

    let mut cek = derive_cas_chunk_key(cas_master_seed, expected_chunk_index);
    let nonce = XNonce::try_from(&raw[6..30]).map_err(|_| CoreError::MalformedEnvelope)?;

    let mut aad = [0u8; 30 + 16 + 16];
    aad[0..30].copy_from_slice(&raw[0..30]);
    aad[30..46].copy_from_slice(account_uuid);
    aad[46..62].copy_from_slice(chunk_id);

    let cipher = XChaCha20Poly1305::new((&*cek).into());
    let open_res = cipher.decrypt(
        &nonce,
        chacha20poly1305::aead::Payload {
            msg: &raw[30..],
            aad: &aad,
        },
    );

    zeroize_with_fence(&mut *cek);
    zeroize_with_fence(&mut aad);

    let mut frame = Zeroizing::new(open_res.map_err(|_| CoreError::AeadOpenFailed)?);
    let payload_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if payload_len > CAS_CHUNK_MAX_PAYLOAD_LEN {
        zeroize_with_fence(&mut *frame);
        return Err(CoreError::MalformedEnvelope);
    }

    let mut pad_acc = 0u8;
    for &b in &frame[4 + payload_len..] {
        pad_acc |= b;
    }
    if bool::from(!pad_acc.ct_eq(&0u8)) {
        zeroize_with_fence(&mut *frame);
        return Err(CoreError::MalformedEnvelope);
    }

    let out = Zeroizing::new(frame[4..4 + payload_len].to_vec());
    zeroize_with_fence(&mut *frame);
    Ok(out)
}
