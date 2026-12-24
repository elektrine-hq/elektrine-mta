//! Pure-Rust FIPS 203 ML-KEM-768 primitives for TLS 1.3 `X25519MLKEM768` hybrid
//! key exchange (`draft-ietf-tls-ecdhe-mlkem`).

use ml_kem::{B32, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed};
use zeroize::Zeroizing;

use crate::{
    CoreError, MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_SEED_LEN, fill_random,
    zeroize_with_fence,
};

/// Ephemeral or static FIPS 203 ML-KEM-768 keypair backed by a zeroized 64-byte
/// seed (`d || z`).
pub struct MlKem768Keypair {
    seed: Zeroizing<[u8; MLKEM768_SEED_LEN]>,
    ek: [u8; MLKEM768_EK_LEN],
}

impl MlKem768Keypair {
    /// Generates a fresh ML-KEM-768 keypair using OS entropy (`getrandom`).
    pub fn generate() -> Result<Self, CoreError> {
        let mut seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        fill_random(seed.as_mut_slice())?;
        Ok(Self::from_seed(seed))
    }

    /// Derives an ML-KEM-768 keypair deterministically from a 64-byte FIPS 203 seed.
    pub fn from_seed(seed: Zeroizing<[u8; MLKEM768_SEED_LEN]>) -> Self {
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed));
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let mut ek = [0u8; MLKEM768_EK_LEN];
        ek.copy_from_slice(ek_bytes.as_slice());
        Self { seed, ek }
    }

    /// Returns the 1184-byte FIPS 203 encapsulation (public) key.
    #[inline]
    pub const fn encapsulation_key(&self) -> &[u8; MLKEM768_EK_LEN] {
        &self.ek
    }

    /// Decapsulates a 1088-byte ML-KEM-768 ciphertext into a zeroized 32-byte
    /// shared secret.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        let ct_arr: [u8; MLKEM768_CT_LEN] = ct
            .try_into()
            .map_err(|_| CoreError::MalformedEnvelope)?;
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*self.seed));
        let mut ss_raw = dk.decapsulate(&ct_arr.into());
        let mut ss = Zeroizing::new([0u8; 32]);
        ss.copy_from_slice(ss_raw.as_slice());
        zeroize_with_fence(ss_raw.as_mut_slice());
        Ok(ss)
    }
}

/// Validates a 1184-byte ML-KEM-768 encapsulation key per FIPS 203 §7.2 and
/// encapsulates a fresh random 32-byte shared secret into a 1088-byte ciphertext.
pub fn encapsulate(
    ek_bytes: &[u8],
) -> Result<([u8; MLKEM768_CT_LEN], Zeroizing<[u8; 32]>), CoreError> {
    let ek_arr: [u8; MLKEM768_EK_LEN] = ek_bytes
        .try_into()
        .map_err(|_| CoreError::InvalidPublicKeyBundle)?;
    let ek = EncapsulationKey::<MlKem768>::new((&ek_arr).into())
        .map_err(|_| CoreError::InvalidPublicKeyBundle)?;

    let mut m_rand = B32::default();
    fill_random(m_rand.as_mut_slice())?;
    let (ct_raw, mut ss_raw) = ek.encapsulate_deterministic(&m_rand);
    zeroize_with_fence(m_rand.as_mut_slice());

    let mut ct = [0u8; MLKEM768_CT_LEN];
    ct.copy_from_slice(ct_raw.as_slice());
    let mut ss = Zeroizing::new([0u8; 32]);
    ss.copy_from_slice(ss_raw.as_slice());
    zeroize_with_fence(ss_raw.as_mut_slice());
    Ok((ct, ss))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem768_roundtrip_and_invalid_lengths() {
        let kp = MlKem768Keypair::generate().unwrap();
        assert_eq!(kp.encapsulation_key().len(), MLKEM768_EK_LEN);

        let (ct, ss_sender) = encapsulate(kp.encapsulation_key()).unwrap();
        assert_eq!(ct.len(), MLKEM768_CT_LEN);
        let ss_receiver = kp.decapsulate(&ct).unwrap();
        assert_eq!(&*ss_sender, &*ss_receiver);

        assert!(encapsulate(&[0u8; 100]).is_err());
        assert!(kp.decapsulate(&[0u8; 100]).is_err());
    }
}
