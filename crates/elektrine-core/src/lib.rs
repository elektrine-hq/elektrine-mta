#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use core::fmt;
use core::sync::atomic::{Ordering, compiler_fence};

use hmac::Hmac;
use sha2::Sha256;
pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod attested_rln;
pub mod canary_trap;
pub mod ctx_aead;
pub mod dpf_pir;
pub mod edge_seal;
pub mod epoch_chain;
pub mod frost_ed25519;
pub mod hybrid;
pub mod intel_tdx;
pub mod kt_vrf;
pub mod kvac_groups;
pub mod mail_format;
pub mod mlkem768;
pub mod monarch_p256;
pub mod ohttp;
pub mod omr;
pub mod omr_v2;
pub mod opaque;
pub mod p256_primitives;
pub mod pq_x3dh_email;
pub mod ristretto_voprf;
pub mod rosenpass;
pub mod runtime_invariants;
pub mod sealed_records;
pub mod shamir;
pub mod split_mx_ecdsa;
pub mod split_mx_gc;
pub mod split_mx_gmw;
pub mod split_mx_ot;
pub mod stark_vrf;
pub mod threshold_rsa;
pub mod vault;
pub mod vdf;
pub mod voprf;
pub mod vouchers;
pub mod xwing;

pub use canary_trap::*;
pub use ctx_aead::*;
pub use dpf_pir::*;
pub use ed25519_dalek::VerifyingKey as KtVerifyingKey;
pub use edge_seal::*;
pub use epoch_chain::*;
pub use frost_ed25519::*;
pub use hybrid::*;
pub use intel_tdx::*;
pub use kt_vrf::*;
pub use kvac_groups::*;
pub use mail_format::*;
pub use monarch_p256::*;
pub use omr::*;
pub use omr_v2::*;
pub use opaque::*;
pub use p256_primitives::*;
pub use ristretto_voprf::*;
pub use rosenpass::*;
pub use sealed_records::*;
pub use shamir::*;
pub use split_mx_ecdsa::*;
pub use split_mx_gc::*;
pub use split_mx_gmw::*;
pub use split_mx_ot::*;
pub use stark_vrf::*;
pub use threshold_rsa::*;
pub use vault::*;
pub use vdf::*;
pub use voprf::*;
pub use vouchers::*;
pub use xwing::*;

pub(crate) type HmacSha256 = Hmac<Sha256>;

pub const HEADER_BLOB_LEN: usize = 2_048;

pub const BODY_BLOB_LEN: usize = 65_536;

pub const CHAT_FRAME_LEN: usize = 4_096;

pub const CAS_CHUNK_LEN: usize = 1_048_576;

pub const MVK_HEADER_FRAME_LEN: usize = 1_984;

pub const MVK_HEADER_MAX_PAYLOAD_LEN: usize = MVK_HEADER_FRAME_LEN - 4;

pub const MLKEM768_EK_LEN: usize = 1_184;

pub const MLKEM768_SEED_LEN: usize = 64;

pub const MLKEM768_DK_LEN: usize = 2_400;

pub const MLKEM768_CT_LEN: usize = 1_088;

pub const X25519_KEY_LEN: usize = 32;

pub const XCHACHA_NONCE_LEN: usize = 24;

pub const AEAD_TAG_LEN: usize = 16;

pub const HYBRID_PUBKEY_BUNDLE_LEN: usize = 1 + X25519_KEY_LEN + MLKEM768_EK_LEN + 64;

pub const HYBRID_ENVELOPE_OVERHEAD: usize =
    1 + 1 + X25519_KEY_LEN + MLKEM768_CT_LEN + XCHACHA_NONCE_LEN + AEAD_TAG_LEN;

pub const HYBRID_HEADER_MAX_PAYLOAD_LEN: usize = HEADER_BLOB_LEN - HYBRID_ENVELOPE_OVERHEAD - 4;

pub const HYBRID_CHAT_MAX_PAYLOAD_LEN: usize = CHAT_FRAME_LEN - HYBRID_ENVELOPE_OVERHEAD - 4;

pub const HYBRID_BODY_MAX_PAYLOAD_LEN: usize = BODY_BLOB_LEN - HYBRID_ENVELOPE_OVERHEAD - 4;

pub const MVK_ENVELOPE_OVERHEAD: usize = 64;

pub const MVK_BODY_MAX_PAYLOAD_LEN: usize = BODY_BLOB_LEN - MVK_ENVELOPE_OVERHEAD - 4;

pub const CAS_CHUNK_OVERHEAD: usize = 1 + 1 + 4 + XCHACHA_NONCE_LEN + AEAD_TAG_LEN;

pub const CAS_CHUNK_MAX_PAYLOAD_LEN: usize = CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD - 4;

pub(crate) const SUITE_MVK_XCHACHA20_POLY1305: u8 = 0x01;
pub(crate) const SUITE_HYBRID_X25519_MLKEM768_XCHACHA20: u8 = 0x02;
pub(crate) const SUITE_CAS_STREAM_XCHACHA20: u8 = 0x03;

pub(crate) const WRAPPED_MVK_VERSION_V1: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    EntropyUnavailable,
    InvalidKeyEpoch,
    InvalidCustodyMode,
    InvalidRecoverySeedWordCount { found: usize },
    KmsCustodyForbiddenInSovereignMode,
    MissingRecoveryWrapForSovereignMode,
    MissingKmsWrapInStandardMode,
    KeyWrapFailed,
    KeyUnwrapFailed,
    Argon2DerivationFailed,
    InvalidPublicKeyBundle,
    PubkeyMerkleSignatureInvalid,
    LowOrderSharedSecret,
    PayloadTooLarge { len: usize, max: usize },
    MalformedEnvelope,
    EpochMismatch { expected: u8, actual: u8 },
    UnsupportedSuite(u8),
    AeadSealFailed,
    AeadOpenFailed,
    InvalidCanonicalEmail,
    InvalidPublicHandle(&'static str),
    ReservedRouteCollision,
    BurnerAliasEncodingFailed,
    BurnerAliasInvalidToken,
    BurnerAliasRevoked { alias_index: u16 },
    BlindSignatureMathError,
    PrivacyPassVerificationFailed,
    VoucherEpochMismatch { expected: u32, actual: u32 },
    VoucherPurposeMismatch,
    SerializationError,
    EmptySearchQuery,
    InvalidVoprfElement,
    InvalidVoprfScalar,
    ShamirSplitError,
    InvalidShamirShard,
    FrostError(&'static str),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntropyUnavailable => write!(f, "OS CSPRNG entropy unavailable"),
            Self::InvalidKeyEpoch => write!(f, "key_epoch must be in 0x01..=0xFF"),
            Self::InvalidCustodyMode => write!(f, "encryption_mode must be 0 or 1"),
            Self::InvalidRecoverySeedWordCount { found } => {
                write!(
                    f,
                    "recovery seed must contain exactly 12 words (found {found})"
                )
            }
            Self::KmsCustodyForbiddenInSovereignMode => {
                write!(f, "wrapped_mvk_kms must be NULL when encryption_mode = 1")
            }
            Self::MissingRecoveryWrapForSovereignMode => {
                write!(
                    f,
                    "wrapped_mvk_recovery is required when encryption_mode = 1"
                )
            }
            Self::MissingKmsWrapInStandardMode => {
                write!(f, "wrapped_mvk_kms is missing for Mode 0 KMS unwrap")
            }
            Self::KeyWrapFailed => write!(f, "failed to AES-256-GCM wrap MasterVaultKey"),
            Self::KeyUnwrapFailed => write!(f, "failed to unwrap MasterVaultKey"),
            Self::Argon2DerivationFailed => write!(f, "Argon2id key derivation failed"),
            Self::InvalidPublicKeyBundle => write!(f, "malformed HybridPublicKeyBundle"),
            Self::PubkeyMerkleSignatureInvalid => {
                write!(
                    f,
                    "HybridPublicKeyBundle Merkle leaf signature failed verification"
                )
            }
            Self::LowOrderSharedSecret => write!(f, "rejected low-order X25519 point"),
            Self::PayloadTooLarge { len, max } => {
                write!(
                    f,
                    "payload length {len} exceeds uniform frame capacity {max}"
                )
            }
            Self::MalformedEnvelope => write!(f, "malformed ciphertext envelope or padding length"),
            Self::EpochMismatch { expected, actual } => {
                write!(
                    f,
                    "blob key_epoch 0x{actual:02x} did not match key 0x{expected:02x}"
                )
            }
            Self::UnsupportedSuite(tag) => {
                write!(f, "unsupported envelope cipher suite 0x{tag:02x}")
            }
            Self::AeadSealFailed => write!(f, "AEAD encryption failed"),
            Self::AeadOpenFailed => write!(f, "AEAD authentication failed"),
            Self::InvalidCanonicalEmail => write!(f, "invalid RFC 5321/6531 email address"),
            Self::InvalidPublicHandle(reason) => write!(f, "invalid public handle: {reason}"),
            Self::ReservedRouteCollision => {
                write!(f, "handle collides with reserved application route")
            }
            Self::BurnerAliasEncodingFailed => write!(f, "AES-SIV burner alias encoding failed"),
            Self::BurnerAliasInvalidToken => {
                write!(f, "AES-SIV burner alias authentication failed")
            }
            Self::BurnerAliasRevoked { alias_index } => {
                write!(f, "burner alias index {alias_index} is revoked")
            }
            Self::BlindSignatureMathError => {
                write!(f, "RSA blind signature modular arithmetic error")
            }
            Self::PrivacyPassVerificationFailed => {
                write!(f, "Privacy Pass RSA-PSS voucher signature invalid")
            }
            Self::VoucherEpochMismatch { expected, actual } => {
                write!(
                    f,
                    "voucher epoch {actual} does not match active epoch {expected}"
                )
            }
            Self::VoucherPurposeMismatch => write!(f, "voucher purpose mismatch"),
            Self::SerializationError => write!(f, "binary serialization error"),
            Self::EmptySearchQuery => write!(f, "search query contains no indexable tokens"),
            Self::InvalidVoprfElement => {
                write!(
                    f,
                    "invalid RFC 3526 Group 16 VOPRF element or subgroup check failed"
                )
            }
            Self::InvalidVoprfScalar => {
                write!(
                    f,
                    "invalid RFC 3526 Group 16 VOPRF scalar (must be in 1..q)"
                )
            }
            Self::ShamirSplitError => write!(f, "invalid Shamir secret split parameters"),
            Self::InvalidShamirShard => write!(f, "invalid or corrupted Shamir recovery shard"),
            Self::FrostError(reason) => write!(f, "FROST threshold signature error: {reason}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CoreError {}

#[inline(always)]
pub(crate) fn fill_random(dest: &mut [u8]) -> Result<(), CoreError> {
    getrandom::fill(dest).map_err(|_| CoreError::EntropyUnavailable)
}

#[inline(always)]
pub fn zeroize_with_fence<Z: Zeroize + ?Sized>(secret: &mut Z) {
    secret.zeroize();
    compiler_fence(Ordering::SeqCst);
}

pub fn hmac_sha256_slices(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::{KeyInit, Mac};

    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

pub fn hkdf_sha256_derive_32(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = hkdf::Hkdf::<Sha256>::new(salt, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *out)
        .expect("32-byte HKDF-SHA256 output is always valid");
    out
}

pub(crate) struct CoreRng;

impl rand_core::TryRng for CoreRng {
    type Error = getrandom::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst)
    }
}

impl rand_core::TryCryptoRng for CoreRng {}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct SeededCoreRng {
    key: [u8; 32],
    counter: u64,
}

impl SeededCoreRng {
    pub(crate) fn new() -> Result<Self, CoreError> {
        let mut key = [0u8; 32];
        fill_random(&mut key)?;
        Ok(Self { key, counter: 0 })
    }

    fn fill_infallible(&mut self, dst: &mut [u8]) {
        let mut offset = 0usize;
        while offset < dst.len() {
            let mut hasher = blake3::Hasher::new_keyed(&self.key);
            hasher.update(b"elektrine-seeded-rng-v1|");
            hasher.update(&self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            let mut block = *hasher.finalize().as_bytes();
            let take = (dst.len() - offset).min(block.len());
            dst[offset..offset + take].copy_from_slice(&block[..take]);
            zeroize_with_fence(&mut block);
            offset += take;
        }
    }
}

impl rand_core::TryRng for SeededCoreRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.fill_infallible(&mut buf);
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.fill_infallible(&mut buf);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill_infallible(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SeededCoreRng {}

#[cfg(test)]
mod tests;
