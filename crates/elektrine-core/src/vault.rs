use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU8;

use aes_gcm::aead::{Aead as AesAead, Payload as AesPayload};
use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit};
use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use kem::KeyExport;
use ml_kem::{DecapsulationKey, MlKem768, Seed};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    AEAD_TAG_LEN, CoreError, MLKEM768_EK_LEN, WRAPPED_MVK_VERSION_V1, fill_random,
    hybrid::{HybridPublicKeyBundle, HybridSecretKeyBundle, compute_pubkey_leaf_transcript},
    zeroize_with_fence,
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyEpoch(NonZeroU8);

impl KeyEpoch {
    pub const INITIAL: Self = match NonZeroU8::new(0x01) {
        Some(v) => Self(v),
        None => unreachable!(),
    };

    pub const fn new(raw: u8) -> Result<Self, CoreError> {
        match NonZeroU8::new(raw) {
            Some(nz) => Ok(Self(nz)),
            None => Err(CoreError::InvalidKeyEpoch),
        }
    }

    #[inline(always)]
    pub const fn as_u8(self) -> u8 {
        self.0.get()
    }

    pub const fn next(self) -> Result<Self, CoreError> {
        match self.0.get().checked_add(1) {
            Some(next) => Self::new(next),
            None => Err(CoreError::InvalidKeyEpoch),
        }
    }
}

impl fmt::Debug for KeyEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyEpoch(0x{:02x})", self.as_u8())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultDomain {
    Mail,
    Chat,
    Engram,
    Soma,
    Profile,
    ApSigning,
    OpfsSqlite,
}

impl VaultDomain {
    #[inline]
    pub const fn hkdf_info(self) -> &'static [u8] {
        match self {
            Self::Mail => b"elektrine-v1/subkey/mail",
            Self::Chat => b"elektrine-v1/subkey/chat",
            Self::Engram => b"elektrine-v1/subkey/engram",
            Self::Soma => b"elektrine-v1/subkey/soma",
            Self::Profile => b"profile-v1",
            Self::ApSigning => b"ap-signing-v1",
            Self::OpfsSqlite => b"elektrine-v1/subkey/opfs-sqlite",
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedSubKey([u8; 32]);

impl DerivedSubKey {
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for DerivedSubKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedSubKey([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i16)]
pub enum CustodyMode {
    StandardKms = 0,
    SovereignZeroKnowledge = 1,
}

impl CustodyMode {
    pub const fn from_i16(raw: i16) -> Result<Self, CoreError> {
        match raw {
            0 => Ok(Self::StandardKms),
            1 => Ok(Self::SovereignZeroKnowledge),
            _ => Err(CoreError::InvalidCustodyMode),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedMvkBundle {
    pub encryption_mode: CustodyMode,
    pub wrapped_mvk_client: Vec<u8>,
    pub wrapped_mvk_recovery: Option<Vec<u8>>,
    pub wrapped_mvk_kms: Option<Vec<u8>>,
}

impl WrappedMvkBundle {
    pub fn validate_invariants(&self) -> Result<(), CoreError> {
        match self.encryption_mode {
            CustodyMode::StandardKms => {
                if self.wrapped_mvk_kms.is_none() {
                    return Err(CoreError::MissingKmsWrapInStandardMode);
                }
                Ok(())
            }
            CustodyMode::SovereignZeroKnowledge => {
                if self.wrapped_mvk_kms.is_some() {
                    return Err(CoreError::KmsCustodyForbiddenInSovereignMode);
                }
                if self.wrapped_mvk_recovery.is_none() {
                    return Err(CoreError::MissingRecoveryWrapForSovereignMode);
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SovereignCustodyUpgrade {
    pub encryption_mode: i16,
    pub wrapped_mvk_client: Vec<u8>,
    pub wrapped_mvk_recovery: Vec<u8>,
    pub wrapped_mvk_kms: Option<Vec<u8>>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterVaultKey([u8; 32]);

impl fmt::Debug for MasterVaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterVaultKey([REDACTED-256BIT])")
    }
}

impl MasterVaultKey {
    pub fn generate() -> Result<Self, CoreError> {
        let mut raw = [0u8; 32];
        fill_random(&mut raw)?;
        Ok(Self(raw))
    }

    pub fn from_raw_zeroizing(raw: &mut [u8; 32]) -> Self {
        let mvk = Self(*raw);
        zeroize_with_fence(raw);
        mvk
    }

    pub fn derive_subkey(&self, domain: VaultDomain) -> DerivedSubKey {
        let hk = Hkdf::<Sha256>::new(Some(b"elektrine-mvk-root-salt-v1"), &self.0);
        let mut out = [0u8; 32];
        hk.expand(domain.hkdf_info(), &mut out)
            .expect("32-byte HKDF-SHA256 output is always valid");
        DerivedSubKey(out)
    }

    pub fn derive_epoch_symmetric_key(
        &self,
        domain: VaultDomain,
        epoch: KeyEpoch,
    ) -> DerivedSubKey {
        let hk = Hkdf::<Sha256>::new(Some(b"elektrine-mvk-epoch-sym-v1"), &self.0);
        let mut info = Vec::with_capacity(domain.hkdf_info().len() + 8);
        info.extend_from_slice(domain.hkdf_info());
        info.extend_from_slice(b"/epoch/");
        info.push(epoch.as_u8());
        let mut out = [0u8; 32];
        hk.expand(&info, &mut out)
            .expect("32-byte HKDF-SHA256 output is always valid");
        zeroize_with_fence(&mut info);
        DerivedSubKey(out)
    }

    pub fn derive_ap_signing_key(&self) -> SigningKey {
        let sub = self.derive_subkey(VaultDomain::ApSigning);
        SigningKey::from_bytes(sub.as_bytes())
    }

    pub fn sign_ap_activity(&self, message: &[u8]) -> ([u8; 32], [u8; 64]) {
        let signer = self.derive_ap_signing_key();
        let vk = signer.verifying_key().to_bytes();
        let sig: EdSignature = signer.sign(message);
        (vk, sig.to_bytes())
    }

    pub fn derive_siv_alias_master_key(&self) -> Zeroizing<[u8; 64]> {
        let hk = Hkdf::<Sha256>::new(Some(b"elektrine-mvk-root-salt-v1"), &self.0);
        let mut out = Zeroizing::new([0u8; 64]);
        hk.expand(b"elektrine-siv-alias-master-v1", &mut *out)
            .expect("64-byte HKDF-SHA256 output is always valid");
        out
    }

    pub fn derive_epoch_kem_keypair(
        &self,
        epoch: KeyEpoch,
    ) -> Result<(HybridPublicKeyBundle, HybridSecretKeyBundle), CoreError> {
        let label = format!("kem-epoch-{}", epoch.as_u8());
        let hk = Hkdf::<Sha256>::new(Some(b"elektrine-kem-epoch-salt-v1"), &self.0);

        let mut seed_material = Zeroizing::new([0u8; 128]);
        hk.expand(label.as_bytes(), &mut *seed_material)
            .map_err(|_| CoreError::KeyWrapFailed)?;

        let mut x25519_bytes = [0u8; 32];
        x25519_bytes.copy_from_slice(&seed_material[0..32]);
        let x25519_sk = X25519Secret::from(x25519_bytes);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);
        zeroize_with_fence(&mut x25519_bytes);

        let mut mlkem768_seed = [0u8; 64];
        mlkem768_seed[0..32].copy_from_slice(&seed_material[32..64]);
        mlkem768_seed[32..64].copy_from_slice(&seed_material[64..96]);
        let seed_arr: Seed = mlkem768_seed.into();
        let mlkem_dk = DecapsulationKey::<MlKem768>::from_seed(seed_arr);
        let mlkem_ek = mlkem_dk.encapsulation_key();

        let mut leaf_sig_seed = [0u8; 32];
        leaf_sig_seed.copy_from_slice(&seed_material[96..128]);
        let leaf_signer = SigningKey::from_bytes(&leaf_sig_seed);
        let leaf_verifier = leaf_signer.verifying_key();
        zeroize_with_fence(&mut leaf_sig_seed);

        let ek_encoded = mlkem_ek.to_bytes();
        let mut mlkem768_ek = [0u8; MLKEM768_EK_LEN];
        mlkem768_ek.copy_from_slice(ek_encoded.as_slice());

        let leaf_digest = compute_pubkey_leaf_transcript(epoch, x25519_pk.as_bytes(), &mlkem768_ek);
        let sig: EdSignature = leaf_signer.sign(&leaf_digest);

        let pub_bundle = HybridPublicKeyBundle {
            key_epoch: epoch,
            x25519_pk: *x25519_pk.as_bytes(),
            mlkem768_ek,
            merkle_leaf_sig: sig.to_bytes(),
        };
        let _ = leaf_verifier;

        let sec_bundle = HybridSecretKeyBundle {
            key_epoch: epoch,
            x25519_sk: x25519_sk.to_bytes(),
            mlkem768_seed,
            mlkem768_dk_expanded: Vec::new(),
            x25519_pk: *x25519_pk.as_bytes(),
            mlkem768_ek,
        };

        Ok((pub_bundle, sec_bundle))
    }

    pub fn derive_epoch_leaf_verifying_key(
        &self,
        epoch: KeyEpoch,
    ) -> Result<VerifyingKey, CoreError> {
        let label = format!("kem-epoch-{}", epoch.as_u8());
        let hk = Hkdf::<Sha256>::new(Some(some_or_salt()), &self.0);
        let mut seed_material = Zeroizing::new([0u8; 128]);
        hk.expand(label.as_bytes(), &mut *seed_material)
            .map_err(|_| CoreError::KeyWrapFailed)?;
        let mut leaf_sig_seed = [0u8; 32];
        leaf_sig_seed.copy_from_slice(&seed_material[96..128]);
        let signer = SigningKey::from_bytes(&leaf_sig_seed);
        zeroize_with_fence(&mut leaf_sig_seed);
        Ok(signer.verifying_key())
    }

    pub fn wrap_for_standard_kms(
        &self,
        account_uuid: &[u8; 16],
        client_secret: &[u8],
        server_ram_kms_key: &[u8; 32],
    ) -> Result<WrappedMvkBundle, CoreError> {
        let mut client_kek =
            derive_argon2id_kek(client_secret, account_uuid, b"elektrine-client-wrap-v1")?;
        let wrapped_mvk_client = aes256_gcm_wrap_mvk(
            &client_kek,
            &self.0,
            account_uuid,
            CustodyMode::StandardKms,
            b"client-secret",
        )?;
        zeroize_with_fence(&mut *client_kek);

        let mut kms_kek = derive_hkdf_kek(
            server_ram_kms_key,
            account_uuid,
            b"elektrine-ram-kms-wrap-v1",
        );
        let wrapped_mvk_kms = aes256_gcm_wrap_mvk(
            &kms_kek,
            &self.0,
            account_uuid,
            CustodyMode::StandardKms,
            b"volatile-ram-kms",
        )?;
        zeroize_with_fence(&mut *kms_kek);

        Ok(WrappedMvkBundle {
            encryption_mode: CustodyMode::StandardKms,
            wrapped_mvk_client,
            wrapped_mvk_recovery: None,
            wrapped_mvk_kms: Some(wrapped_mvk_kms),
        })
    }

    pub fn unwrap_from_standard_client(
        account_uuid: &[u8; 16],
        wrapped_mvk_client: &[u8],
        client_secret: &[u8],
    ) -> Result<Self, CoreError> {
        let mut client_kek =
            derive_argon2id_kek(client_secret, account_uuid, b"elektrine-client-wrap-v1")?;
        let res = aes256_gcm_unwrap_mvk(
            &client_kek,
            wrapped_mvk_client,
            account_uuid,
            CustodyMode::StandardKms,
            b"client-secret",
        );
        zeroize_with_fence(&mut *client_kek);
        res
    }

    pub fn unwrap_from_standard_kms(
        account_uuid: &[u8; 16],
        wrapped_mvk_kms: &[u8],
        server_ram_kms_key: &[u8; 32],
    ) -> Result<Self, CoreError> {
        let mut kms_kek = derive_hkdf_kek(
            server_ram_kms_key,
            account_uuid,
            b"elektrine-ram-kms-wrap-v1",
        );
        let res = aes256_gcm_unwrap_mvk(
            &kms_kek,
            wrapped_mvk_kms,
            account_uuid,
            CustodyMode::StandardKms,
            b"volatile-ram-kms",
        );
        zeroize_with_fence(&mut *kms_kek);
        res
    }

    pub fn wrap_for_sovereign_prf(
        &self,
        account_uuid: &[u8; 16],
        webauthn_prf_output: &[u8; 32],
        recovery_seed_phrase: &str,
    ) -> Result<SovereignCustodyUpgrade, CoreError> {
        let normalized_seed = normalize_twelve_word_seed(recovery_seed_phrase)?;

        let mut prf_kek = derive_hkdf_kek(
            webauthn_prf_output,
            account_uuid,
            b"elektrine-webauthn-prf-v1",
        );
        let wrapped_mvk_client = aes256_gcm_wrap_mvk(
            &prf_kek,
            &self.0,
            account_uuid,
            CustodyMode::SovereignZeroKnowledge,
            b"webauthn-l3-prf",
        )?;
        zeroize_with_fence(&mut *prf_kek);

        let mut recovery_kek = derive_argon2id_kek(
            normalized_seed.as_bytes(),
            account_uuid,
            b"elektrine-recovery-12word-v1",
        )?;
        let wrapped_mvk_recovery = aes256_gcm_wrap_mvk(
            &recovery_kek,
            &self.0,
            account_uuid,
            CustodyMode::SovereignZeroKnowledge,
            b"argon2id-12word-seed",
        )?;
        zeroize_with_fence(&mut *recovery_kek);

        Ok(SovereignCustodyUpgrade {
            encryption_mode: CustodyMode::SovereignZeroKnowledge as i16,
            wrapped_mvk_client,
            wrapped_mvk_recovery,
            wrapped_mvk_kms: None,
        })
    }

    pub fn unwrap_from_sovereign_prf(
        account_uuid: &[u8; 16],
        wrapped_mvk_client: &[u8],
        webauthn_prf_output: &[u8; 32],
    ) -> Result<Self, CoreError> {
        let mut prf_kek = derive_hkdf_kek(
            webauthn_prf_output,
            account_uuid,
            b"elektrine-webauthn-prf-v1",
        );
        let res = aes256_gcm_unwrap_mvk(
            &prf_kek,
            wrapped_mvk_client,
            account_uuid,
            CustodyMode::SovereignZeroKnowledge,
            b"webauthn-l3-prf",
        );
        zeroize_with_fence(&mut *prf_kek);
        res
    }

    pub fn unwrap_from_recovery_seed(
        account_uuid: &[u8; 16],
        wrapped_mvk_recovery: &[u8],
        recovery_seed_phrase: &str,
    ) -> Result<Self, CoreError> {
        let normalized_seed = normalize_twelve_word_seed(recovery_seed_phrase)?;
        let mut recovery_kek = derive_argon2id_kek(
            normalized_seed.as_bytes(),
            account_uuid,
            b"elektrine-recovery-12word-v1",
        )?;
        let res = aes256_gcm_unwrap_mvk(
            &recovery_kek,
            wrapped_mvk_recovery,
            account_uuid,
            CustodyMode::SovereignZeroKnowledge,
            b"argon2id-12word-seed",
        );
        zeroize_with_fence(&mut *recovery_kek);
        res
    }

    pub fn upgrade_to_sovereign_zero_knowledge(
        account_uuid: &[u8; 16],
        bundle: &mut WrappedMvkBundle,
        current_client_secret: &[u8],
        webauthn_prf_output: &[u8; 32],
        recovery_seed_phrase: &str,
    ) -> Result<SovereignCustodyUpgrade, CoreError> {
        let mvk = Self::unwrap_from_standard_client(
            account_uuid,
            &bundle.wrapped_mvk_client,
            current_client_secret,
        )?;

        let upgrade =
            mvk.wrap_for_sovereign_prf(account_uuid, webauthn_prf_output, recovery_seed_phrase)?;

        if let Some(mut kms_blob) = bundle.wrapped_mvk_kms.take() {
            zeroize_with_fence(&mut kms_blob);
        }
        zeroize_with_fence(&mut bundle.wrapped_mvk_client);

        bundle.encryption_mode = CustodyMode::SovereignZeroKnowledge;
        bundle.wrapped_mvk_client = upgrade.wrapped_mvk_client.clone();
        bundle.wrapped_mvk_recovery = Some(upgrade.wrapped_mvk_recovery.clone());
        bundle.wrapped_mvk_kms = None;
        bundle.validate_invariants()?;

        Ok(upgrade)
    }

    pub fn to_zeroizing_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0)
    }
}

#[inline(always)]
const fn some_or_salt() -> &'static [u8] {
    b"elektrine-kem-epoch-salt-v1"
}

pub(crate) fn derive_hkdf_kek(
    ikm: &[u8; 32],
    account_uuid: &[u8; 16],
    domain: &[u8],
) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(account_uuid), ikm);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(domain, &mut *kek)
        .expect("32-byte HKDF-SHA256 output is always valid");
    kek
}

pub fn derive_argon2id_raw(
    secret: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if salt.len() < 8 {
        return Err(CoreError::Argon2DerivationFailed);
    }
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|_| CoreError::Argon2DerivationFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(secret, salt, &mut *out)
        .map_err(|_| CoreError::Argon2DerivationFailed)?;
    Ok(out)
}

pub(crate) fn derive_argon2id_kek(
    secret: &[u8],
    account_uuid: &[u8; 16],
    domain: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(account_uuid);
    let salt = hasher.finalize();

    #[cfg(not(test))]
    let m_cost_kib: u32 = 65_536;
    #[cfg(test)]
    let m_cost_kib: u32 = 8_192;

    let params =
        Params::new(m_cost_kib, 3, 4, Some(32)).map_err(|_| CoreError::Argon2DerivationFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(secret, salt.as_bytes(), &mut *out)
        .map_err(|_| CoreError::Argon2DerivationFailed)?;
    Ok(out)
}

pub(crate) fn normalize_twelve_word_seed(seed: &str) -> Result<Zeroizing<String>, CoreError> {
    let mut words: Vec<String> = seed
        .split_whitespace()
        .map(|w| w.nfkc().collect::<String>().to_lowercase())
        .filter(|w| !w.is_empty())
        .collect();
    let count = words.len();
    if count != 12 {
        for w in &mut words {
            zeroize_with_fence(w);
        }
        return Err(CoreError::InvalidRecoverySeedWordCount { found: count });
    }
    let joined = Zeroizing::new(words.join(" "));
    for w in &mut words {
        zeroize_with_fence(w);
    }
    Ok(joined)
}

pub(crate) fn build_mvk_wrap_aad(
    account_uuid: &[u8; 16],
    mode: CustodyMode,
    slot_label: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + slot_label.len());
    aad.extend_from_slice(b"elektrine-mvk-wrap-v1|");
    aad.extend_from_slice(account_uuid);
    aad.push(mode as u8);
    aad.extend_from_slice(slot_label);
    aad
}

pub(crate) fn aes256_gcm_wrap_mvk(
    kek: &[u8; 32],
    mvk_bytes: &[u8; 32],
    account_uuid: &[u8; 16],
    mode: CustodyMode,
    slot_label: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| CoreError::KeyWrapFailed)?;
    let mut nonce_bytes = [0u8; 12];
    fill_random(&mut nonce_bytes)?;
    let aad = build_mvk_wrap_aad(account_uuid, mode, slot_label);

    let ciphertext = cipher
        .encrypt(
            (&nonce_bytes).into(),
            AesPayload {
                msg: mvk_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::KeyWrapFailed)?;

    let mut out = Vec::with_capacity(1 + 12 + ciphertext.len());
    out.push(WRAPPED_MVK_VERSION_V1);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    zeroize_with_fence(&mut nonce_bytes);
    Ok(out)
}

pub(crate) fn aes256_gcm_unwrap_mvk(
    kek: &[u8; 32],
    wrapped: &[u8],
    account_uuid: &[u8; 16],
    mode: CustodyMode,
    slot_label: &[u8],
) -> Result<MasterVaultKey, CoreError> {
    if wrapped.len() != 1 + 12 + 32 + AEAD_TAG_LEN || wrapped[0] != WRAPPED_MVK_VERSION_V1 {
        return Err(CoreError::KeyUnwrapFailed);
    }
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| CoreError::KeyUnwrapFailed)?;
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&wrapped[1..13]);
    let aad = build_mvk_wrap_aad(account_uuid, mode, slot_label);

    let mut plain = cipher
        .decrypt(
            (&nonce_arr).into(),
            AesPayload {
                msg: &wrapped[13..],
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::KeyUnwrapFailed)?;

    let mut raw = [0u8; 32];
    raw.copy_from_slice(&plain);
    zeroize_with_fence(&mut plain);
    Ok(MasterVaultKey(raw))
}
