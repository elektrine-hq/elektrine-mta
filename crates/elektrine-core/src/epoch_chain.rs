use alloc::vec::Vec;
use core::fmt;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    AEAD_TAG_LEN, CoreError, MLKEM768_EK_LEN, MLKEM768_SEED_LEN, X25519_KEY_LEN, XCHACHA_NONCE_LEN,
    XWING_CIPHERTEXT_LEN, XWING_PUBLIC_KEY_LEN, XWingSecretKey, fill_random,
    hybrid::{HybridPublicKeyBundle, HybridSecretKeyBundle},
    vault::KeyEpoch,
    xwing_encapsulate, zeroize_with_fence,
};

/// Raw entropy size for an independent epoch keypair:
/// 32-byte X25519 secret scalar || 64-byte ML-KEM-768 seed.
pub const EPOCH_SECRET_RAW_LEN: usize = X25519_KEY_LEN + MLKEM768_SEED_LEN;

/// Fixed byte length of a `WrappedEpochLink::sealed_secret_blob`:
/// 1120B X-Wing ciphertext + 24B XChaCha20 nonce + 96B secret + 16B Poly1305 tag.
pub const WRAPPED_EPOCH_BLOB_LEN: usize =
    XWING_CIPHERTEXT_LEN + XCHACHA_NONCE_LEN + EPOCH_SECRET_RAW_LEN + AEAD_TAG_LEN;

const EPOCH_WRAP_AAD_PREFIX: &[u8] = b"elektrine-epoch-chain-v1\0";

/// An independent, freshly generated hybrid post-quantum keypair (`X25519 + ML-KEM-768`)
/// for a single `KeyEpoch`.
///
/// Unlike deterministic HKDF derivation from `MasterVaultKey`, each epoch is generated
/// from fresh independent entropy so compromising epoch `i` (or `MasterVaultKey` alone)
/// cannot derive keys for future epochs `j > i`.
pub struct IndependentEpochKeypair {
    epoch: KeyEpoch,
    raw_secret: Zeroizing<[u8; EPOCH_SECRET_RAW_LEN]>,
    secret_bundle: HybridSecretKeyBundle,
    public_bundle: HybridPublicKeyBundle,
}

impl Drop for IndependentEpochKeypair {
    fn drop(&mut self) {
        zeroize_with_fence(&mut *self.raw_secret);
    }
}

impl fmt::Debug for IndependentEpochKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndependentEpochKeypair")
            .field("epoch", &self.epoch)
            .field("public_bundle", &self.public_bundle)
            .finish()
    }
}

impl IndependentEpochKeypair {
    /// Generates a new independent epoch keypair from CSPRNG entropy.
    pub fn generate(epoch: KeyEpoch) -> Result<Self, CoreError> {
        let mut entropy = Zeroizing::new([0u8; EPOCH_SECRET_RAW_LEN]);
        fill_random(&mut *entropy)?;
        Self::from_entropy(epoch, &entropy)
    }

    /// Constructs an independent epoch keypair from caller-supplied 96-byte entropy
    /// (`x25519_sk[32] || mlkem768_seed[64]`).
    pub fn from_entropy(
        epoch: KeyEpoch,
        entropy: &[u8; EPOCH_SECRET_RAW_LEN],
    ) -> Result<Self, CoreError> {
        let secret_bundle = HybridSecretKeyBundle::from_raw_keys(
            epoch,
            &entropy[..X25519_KEY_LEN],
            &entropy[X25519_KEY_LEN..],
        )?;
        let public_bundle = HybridPublicKeyBundle {
            key_epoch: epoch,
            x25519_pk: *secret_bundle.x25519_public_key(),
            mlkem768_ek: *secret_bundle.mlkem768_encapsulation_key(),
            merkle_leaf_sig: [0u8; 64],
        };
        Ok(Self {
            epoch,
            raw_secret: Zeroizing::new(*entropy),
            secret_bundle,
            public_bundle,
        })
    }

    #[inline]
    pub const fn epoch(&self) -> KeyEpoch {
        self.epoch
    }

    #[inline]
    pub const fn public_bundle(&self) -> &HybridPublicKeyBundle {
        &self.public_bundle
    }

    #[inline]
    pub const fn secret_bundle(&self) -> &HybridSecretKeyBundle {
        &self.secret_bundle
    }

    #[inline]
    pub fn raw_secret_bytes(&self) -> &[u8; EPOCH_SECRET_RAW_LEN] {
        &self.raw_secret
    }

    pub fn clone_keypair(&self) -> Result<Self, CoreError> {
        Self::from_entropy(self.epoch, &self.raw_secret)
    }

    /// Builds the X-Wing public key layout (`mlkem768_ek || x25519_pk`) for this epoch.
    pub fn xwing_public_key(&self) -> [u8; XWING_PUBLIC_KEY_LEN] {
        let mut pk = [0u8; XWING_PUBLIC_KEY_LEN];
        pk[..MLKEM768_EK_LEN].copy_from_slice(&self.public_bundle.mlkem768_ek);
        pk[MLKEM768_EK_LEN..].copy_from_slice(&self.public_bundle.x25519_pk);
        pk
    }

    fn xwing_secret_key(&self) -> XWingSecretKey {
        let mut x25519_sk = Zeroizing::new([0u8; X25519_KEY_LEN]);
        x25519_sk.copy_from_slice(&self.raw_secret[..X25519_KEY_LEN]);
        let mut mlkem_seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        mlkem_seed.copy_from_slice(&self.raw_secret[X25519_KEY_LEN..]);
        XWingSecretKey::from_components(mlkem_seed, x25519_sk)
    }
}

/// Encrypted historical link: wraps `prev_epoch`'s independent secret material under
/// `wrapped_by_epoch`'s hybrid post-quantum public key (`X-Wing + XChaCha20-Poly1305`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedEpochLink {
    pub prev_epoch: KeyEpoch,
    pub wrapped_by_epoch: KeyEpoch,
    pub sealed_secret_blob: Vec<u8>,
}

fn build_epoch_wrap_aad(
    prev_epoch: KeyEpoch,
    wrapped_by_epoch: KeyEpoch,
    target_x25519_pk: &[u8; X25519_KEY_LEN],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(EPOCH_WRAP_AAD_PREFIX.len() + 2 + X25519_KEY_LEN);
    aad.extend_from_slice(EPOCH_WRAP_AAD_PREFIX);
    aad.push(prev_epoch.as_u8());
    aad.push(wrapped_by_epoch.as_u8());
    aad.extend_from_slice(target_x25519_pk);
    aad
}

/// Wraps `prev`'s secret material under `next`'s hybrid public key so a holder of
/// `next` can recover `prev` without storing `prev`'s secret in plaintext or deriving
/// `next` deterministically from a static master seed.
pub fn wrap_epoch_secret(
    prev: &IndependentEpochKeypair,
    next: &IndependentEpochKeypair,
) -> Result<WrappedEpochLink, CoreError> {
    if next.epoch().as_u8() <= prev.epoch().as_u8() {
        return Err(CoreError::InvalidKeyEpoch);
    }

    let next_xwing_pk = next.xwing_public_key();
    let (xwing_ct, shared_secret) = xwing_encapsulate(&next_xwing_pk)?;

    let mut nonce_bytes = [0u8; XCHACHA_NONCE_LEN];
    fill_random(&mut nonce_bytes)?;

    let aad = build_epoch_wrap_aad(prev.epoch(), next.epoch(), &next.public_bundle().x25519_pk);
    let cipher = XChaCha20Poly1305::new((&*shared_secret).into());
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &*prev.raw_secret,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::KeyWrapFailed)?;

    let mut blob = Vec::with_capacity(WRAPPED_EPOCH_BLOB_LEN);
    blob.extend_from_slice(&xwing_ct);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);

    Ok(WrappedEpochLink {
        prev_epoch: prev.epoch(),
        wrapped_by_epoch: next.epoch(),
        sealed_secret_blob: blob,
    })
}

/// Unwraps `link` using the `wrapped_by_epoch` secret keypair, returning the recovered
/// `prev_epoch` independent keypair.
pub fn unwrap_epoch_secret(
    link: &WrappedEpochLink,
    holder: &IndependentEpochKeypair,
) -> Result<IndependentEpochKeypair, CoreError> {
    if holder.epoch() != link.wrapped_by_epoch {
        return Err(CoreError::EpochMismatch {
            expected: link.wrapped_by_epoch.as_u8(),
            actual: holder.epoch().as_u8(),
        });
    }
    if link.sealed_secret_blob.len() != WRAPPED_EPOCH_BLOB_LEN {
        return Err(CoreError::KeyUnwrapFailed);
    }

    let xwing_ct: &[u8; XWING_CIPHERTEXT_LEN] = link.sealed_secret_blob[..XWING_CIPHERTEXT_LEN]
        .try_into()
        .map_err(|_| CoreError::KeyUnwrapFailed)?;
    let nonce_arr: [u8; XCHACHA_NONCE_LEN] = link.sealed_secret_blob
        [XWING_CIPHERTEXT_LEN..XWING_CIPHERTEXT_LEN + XCHACHA_NONCE_LEN]
        .try_into()
        .map_err(|_| CoreError::KeyUnwrapFailed)?;
    let aead_ct = &link.sealed_secret_blob[XWING_CIPHERTEXT_LEN + XCHACHA_NONCE_LEN..];

    let holder_xwing = holder.xwing_secret_key();
    let shared_secret = holder_xwing
        .decapsulate(xwing_ct)
        .map_err(|_| CoreError::KeyUnwrapFailed)?;

    let aad = build_epoch_wrap_aad(
        link.prev_epoch,
        link.wrapped_by_epoch,
        &holder.public_bundle().x25519_pk,
    );
    let cipher = XChaCha20Poly1305::new((&*shared_secret).into());
    let nonce = XNonce::from(nonce_arr);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: aead_ct,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::KeyUnwrapFailed)?,
    );

    if plaintext.len() != EPOCH_SECRET_RAW_LEN {
        return Err(CoreError::KeyUnwrapFailed);
    }
    let mut raw = Zeroizing::new([0u8; EPOCH_SECRET_RAW_LEN]);
    raw.copy_from_slice(&plaintext);
    IndependentEpochKeypair::from_entropy(link.prev_epoch, &raw)
}

/// Forward-secret independent epoch key chain:
///
/// - Only the active epoch secret (`current`) is retained in plaintext client memory.
/// - Each rotation generates an independent fresh keypair for `epoch + 1`, wraps the
///   previous epoch secret under `epoch + 1`'s public key, and zeroizes the old secret.
/// - Calling `prune_before(min_epoch)` permanently deletes wrapped links older than
///   `min_epoch`, providing cryptographic forward secrecy for pruned historical epochs.
pub struct EpochKeyChain {
    current: IndependentEpochKeypair,
    links: Vec<WrappedEpochLink>,
}

impl EpochKeyChain {
    pub fn new(initial_epoch: KeyEpoch) -> Result<Self, CoreError> {
        Ok(Self {
            current: IndependentEpochKeypair::generate(initial_epoch)?,
            links: Vec::new(),
        })
    }

    pub fn from_entropy(
        initial_epoch: KeyEpoch,
        entropy: &[u8; EPOCH_SECRET_RAW_LEN],
    ) -> Result<Self, CoreError> {
        Ok(Self {
            current: IndependentEpochKeypair::from_entropy(initial_epoch, entropy)?,
            links: Vec::new(),
        })
    }

    pub fn from_parts(current: IndependentEpochKeypair, links: Vec<WrappedEpochLink>) -> Self {
        Self { current, links }
    }

    #[inline]
    pub const fn current(&self) -> &IndependentEpochKeypair {
        &self.current
    }

    #[inline]
    pub const fn current_epoch(&self) -> KeyEpoch {
        self.current.epoch()
    }

    #[inline]
    pub fn links(&self) -> &[WrappedEpochLink] {
        &self.links
    }

    /// Rotates to `current_epoch + 1` with fresh CSPRNG entropy, wrapping the previous
    /// epoch's secret under the new epoch's public key.
    pub fn rotate(&mut self) -> Result<&WrappedEpochLink, CoreError> {
        let mut entropy = Zeroizing::new([0u8; EPOCH_SECRET_RAW_LEN]);
        fill_random(&mut *entropy)?;
        self.rotate_with_entropy(&entropy)
    }

    /// Rotates to `current_epoch + 1` with caller-provided independent entropy.
    pub fn rotate_with_entropy(
        &mut self,
        next_entropy: &[u8; EPOCH_SECRET_RAW_LEN],
    ) -> Result<&WrappedEpochLink, CoreError> {
        let next_epoch = self.current.epoch().next()?;
        let next = IndependentEpochKeypair::from_entropy(next_epoch, next_entropy)?;
        let link = wrap_epoch_secret(&self.current, &next)?;
        self.current = next;
        self.links.push(link);
        Ok(self.links.last().expect("link just pushed"))
    }

    /// Recovers the independent keypair for `target_epoch` by walking backward through
    /// wrapped links from `current_epoch`. Fails closed if `target_epoch` was pruned.
    pub fn unwrap_epoch(
        &self,
        target_epoch: KeyEpoch,
    ) -> Result<IndependentEpochKeypair, CoreError> {
        if target_epoch == self.current.epoch() {
            return self.current.clone_keypair();
        }
        if target_epoch.as_u8() > self.current.epoch().as_u8() {
            return Err(CoreError::InvalidKeyEpoch);
        }

        let mut cursor = self.current.clone_keypair()?;
        while cursor.epoch() != target_epoch {
            let link = self
                .links
                .iter()
                .rev()
                .find(|l| l.wrapped_by_epoch == cursor.epoch())
                .ok_or(CoreError::KeyUnwrapFailed)?;
            cursor = unwrap_epoch_secret(link, &cursor)?;
            if cursor.epoch().as_u8() < target_epoch.as_u8() {
                return Err(CoreError::KeyUnwrapFailed);
            }
        }
        Ok(cursor)
    }

    /// Permanently deletes all wrapped links with `prev_epoch < min_epoch`.
    /// Returns the number of pruned links.
    pub fn prune_before(&mut self, min_epoch: KeyEpoch) -> usize {
        let before = self.links.len();
        self.links
            .retain(|l| l.prev_epoch.as_u8() >= min_epoch.as_u8());
        before - self.links.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::{seal_header_blob_hybrid, unseal_header_blob_hybrid};

    #[test]
    fn independent_epoch_chain_rotates_unwraps_isolates_and_prunes_for_forward_secrecy() {
        let e1 = KeyEpoch::INITIAL;
        let e2 = e1.next().unwrap();
        let e3 = e2.next().unwrap();

        let mut chain = EpochKeyChain::from_entropy(e1, &[0x11u8; EPOCH_SECRET_RAW_LEN]).unwrap();
        let pub1 = chain.current().public_bundle().clone();
        let leaked_e1 = chain.current().clone_keypair().unwrap();

        let msg1 = seal_header_blob_hybrid(&pub1, b"epoch-1-mail", b"aad-1").unwrap();

        chain
            .rotate_with_entropy(&[0x22u8; EPOCH_SECRET_RAW_LEN])
            .unwrap();
        assert_eq!(chain.current_epoch(), e2);
        let pub2 = chain.current().public_bundle().clone();
        let msg2 = seal_header_blob_hybrid(&pub2, b"epoch-2-mail", b"aad-2").unwrap();

        chain
            .rotate_with_entropy(&[0x33u8; EPOCH_SECRET_RAW_LEN])
            .unwrap();
        assert_eq!(chain.current_epoch(), e3);
        let pub3 = chain.current().public_bundle().clone();
        let msg3 = seal_header_blob_hybrid(&pub3, b"epoch-3-mail", b"aad-3").unwrap();

        // Active epoch 3 can unwrap epoch 2 and epoch 1 and decrypt all historical blobs.
        assert_eq!(
            &*unseal_header_blob_hybrid(chain.current().secret_bundle(), &msg3, b"aad-3").unwrap(),
            b"epoch-3-mail"
        );
        let rec2 = chain.unwrap_epoch(e2).unwrap();
        assert_eq!(
            &*unseal_header_blob_hybrid(rec2.secret_bundle(), &msg2, b"aad-2").unwrap(),
            b"epoch-2-mail"
        );
        let rec1 = chain.unwrap_epoch(e1).unwrap();
        assert_eq!(
            &*unseal_header_blob_hybrid(rec1.secret_bundle(), &msg1, b"aad-1").unwrap(),
            b"epoch-1-mail"
        );

        // Compromise of epoch 1 secret cannot decrypt future epochs 2 or 3.
        assert!(unseal_header_blob_hybrid(leaked_e1.secret_bundle(), &msg2, b"aad-2").is_err());
        assert!(unseal_header_blob_hybrid(leaked_e1.secret_bundle(), &msg3, b"aad-3").is_err());

        // Pruning links before epoch 2 permanently prevents recovering epoch 1 even with epoch 3.
        assert_eq!(chain.prune_before(e2), 1);
        assert_eq!(
            chain.unwrap_epoch(e1).unwrap_err(),
            CoreError::KeyUnwrapFailed
        );
        assert!(chain.unwrap_epoch(e2).is_ok());
        assert!(chain.unwrap_epoch(e3).is_ok());
    }

    #[test]
    fn wrapped_epoch_link_rejects_tampered_ciphertext_and_epoch_mismatch() {
        let e1 = KeyEpoch::INITIAL;
        let e2 = e1.next().unwrap();
        let kp1 =
            IndependentEpochKeypair::from_entropy(e1, &[0x44u8; EPOCH_SECRET_RAW_LEN]).unwrap();
        let kp2 =
            IndependentEpochKeypair::from_entropy(e2, &[0x55u8; EPOCH_SECRET_RAW_LEN]).unwrap();

        let mut link = wrap_epoch_secret(&kp1, &kp2).unwrap();
        assert_eq!(link.sealed_secret_blob.len(), WRAPPED_EPOCH_BLOB_LEN);
        assert!(unwrap_epoch_secret(&link, &kp2).is_ok());

        // Wrong holder epoch fails closed.
        assert!(matches!(
            unwrap_epoch_secret(&link, &kp1),
            Err(CoreError::EpochMismatch { .. })
        ));

        // Flipping a ciphertext byte breaks Poly1305 authentication.
        let last = link.sealed_secret_blob.len() - 1;
        link.sealed_secret_blob[last] ^= 0x01;
        assert_eq!(
            unwrap_epoch_secret(&link, &kp2).unwrap_err(),
            CoreError::KeyUnwrapFailed
        );
    }
}
