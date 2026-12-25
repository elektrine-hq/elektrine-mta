use core::fmt;

use kem::Decapsulate;
use ml_kem::{DecapsulationKey, KeyExport, MlKem768, Seed};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256};
use shake::Shake256;
use subtle::ConstantTimeEq;
use x_wing::{
    Ciphertext as XWingCiphertext, DecapsulationKey as XWingDecapKey,
    EncapsulationKey as XWingEncapKey, TryKeyInit as _,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::{
    CoreError, MLKEM768_CT_LEN, MLKEM768_EK_LEN, X25519_KEY_LEN, fill_random, zeroize_with_fence,
};

pub const XWING_LABEL: [u8; 6] = [0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C];

pub const XWING_SEED_LEN: usize = 32;

pub const XWING_PUBLIC_KEY_LEN: usize = MLKEM768_EK_LEN + X25519_KEY_LEN;

pub const XWING_CIPHERTEXT_LEN: usize = MLKEM768_CT_LEN + X25519_KEY_LEN;

pub const XWING_SHARED_SECRET_LEN: usize = 32;

pub fn xwing_combiner(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_x25519: &[u8; 32],
    pk_x25519: &[u8; 32],
) -> Zeroizing<[u8; XWING_SHARED_SECRET_LEN]> {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, ss_mlkem);
    Digest::update(&mut hasher, ss_x25519);
    Digest::update(&mut hasher, ct_x25519);
    Digest::update(&mut hasher, pk_x25519);
    Digest::update(&mut hasher, XWING_LABEL);
    let out: [u8; 32] = hasher.finalize().into();
    Zeroizing::new(out)
}

pub struct XWingSecretKey {
    seed: Option<Zeroizing<[u8; XWING_SEED_LEN]>>,
    mlkem_seed: Zeroizing<[u8; 64]>,
    x25519_secret: Zeroizing<[u8; X25519_KEY_LEN]>,
    public_key: [u8; XWING_PUBLIC_KEY_LEN],
}

impl Drop for XWingSecretKey {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.seed {
            zeroize_with_fence(&mut **s);
        }
        zeroize_with_fence(&mut *self.mlkem_seed);
        zeroize_with_fence(&mut *self.x25519_secret);
    }
}

impl fmt::Debug for XWingSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingSecretKey([REDACTED])")
    }
}

impl XWingSecretKey {
    pub fn generate() -> Result<Self, CoreError> {
        let mut seed = Zeroizing::new([0u8; XWING_SEED_LEN]);
        fill_random(&mut *seed)?;
        Ok(Self::from_seed(seed))
    }

    pub fn from_seed(seed: Zeroizing<[u8; XWING_SEED_LEN]>) -> Self {
        let mut expanded = Zeroizing::new([0u8; 96]);
        let mut xof = Shake256::default();
        Update::update(&mut xof, &*seed);
        let mut reader = xof.finalize_xof();
        reader.read(&mut *expanded);

        let mut mlkem_seed = Zeroizing::new([0u8; 64]);
        mlkem_seed.copy_from_slice(&expanded[0..64]);

        let mut x25519_secret = Zeroizing::new([0u8; X25519_KEY_LEN]);
        x25519_secret.copy_from_slice(&expanded[64..96]);
        zeroize_with_fence(&mut *expanded);

        let mut sk = Self::from_components(mlkem_seed, x25519_secret);
        sk.seed = Some(seed);
        sk
    }

    pub fn from_components(
        mlkem_seed: Zeroizing<[u8; 64]>,
        x25519_secret: Zeroizing<[u8; X25519_KEY_LEN]>,
    ) -> Self {
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*mlkem_seed));
        let ek_bytes = dk.encapsulation_key().to_bytes();

        let x_sk = X25519Secret::from(*x25519_secret);
        let x_pk = X25519PublicKey::from(&x_sk);

        let mut public_key = [0u8; XWING_PUBLIC_KEY_LEN];
        public_key[..MLKEM768_EK_LEN].copy_from_slice(ek_bytes.as_slice());
        public_key[MLKEM768_EK_LEN..].copy_from_slice(x_pk.as_bytes());

        Self {
            seed: None,
            mlkem_seed,
            x25519_secret,
            public_key,
        }
    }

    #[inline]
    pub const fn public_key_bytes(&self) -> &[u8; XWING_PUBLIC_KEY_LEN] {
        &self.public_key
    }

    #[inline]
    pub fn x25519_public_key_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        self.public_key[MLKEM768_EK_LEN..]
            .try_into()
            .expect("X-Wing public key always ends with 32-byte X25519 key")
    }

    #[inline]
    pub fn x25519_secret_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.x25519_secret
    }

    pub fn decapsulate(
        &self,
        ct: &[u8; XWING_CIPHERTEXT_LEN],
    ) -> Result<Zeroizing<[u8; XWING_SHARED_SECRET_LEN]>, CoreError> {
        let ct_x: &[u8; X25519_KEY_LEN] = ct[MLKEM768_CT_LEN..]
            .try_into()
            .map_err(|_| CoreError::MalformedEnvelope)?;

        let x_sk = X25519Secret::from(*self.x25519_secret);
        let epk = X25519PublicKey::from(*ct_x);
        let ss_x_raw = x_sk.diffie_hellman(&epk);
        let mut ss_x = Zeroizing::new(*ss_x_raw.as_bytes());
        if bool::from(ss_x.ct_eq(&[0u8; 32])) {
            zeroize_with_fence(&mut *ss_x);
            return Err(CoreError::LowOrderSharedSecret);
        }

        if let Some(ref seed) = self.seed {
            zeroize_with_fence(&mut *ss_x);
            let dk = XWingDecapKey::from(**seed);
            let xwing_ct = <&XWingCiphertext>::from(ct);
            let ss_raw = dk.decapsulate(xwing_ct);
            let mut ss = Zeroizing::new([0u8; XWING_SHARED_SECRET_LEN]);
            ss.copy_from_slice(ss_raw.as_slice());
            return Ok(ss);
        }

        let ct_m_slice = &ct[..MLKEM768_CT_LEN];
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*self.mlkem_seed));
        let ct_m_arr: [u8; MLKEM768_CT_LEN] = ct_m_slice
            .try_into()
            .map_err(|_| CoreError::MalformedEnvelope)?;
        let ss_m_raw = dk.decapsulate(&ct_m_arr.into());
        let mut ss_m = Zeroizing::new([0u8; 32]);
        ss_m.copy_from_slice(ss_m_raw.as_slice());

        let ss = xwing_combiner(&ss_m, &ss_x, ct_x, self.x25519_public_key_bytes());
        zeroize_with_fence(&mut *ss_m);
        zeroize_with_fence(&mut *ss_x);
        Ok(ss)
    }
}

pub fn xwing_encapsulate(
    pk: &[u8; XWING_PUBLIC_KEY_LEN],
) -> Result<
    (
        [u8; XWING_CIPHERTEXT_LEN],
        Zeroizing<[u8; XWING_SHARED_SECRET_LEN]>,
    ),
    CoreError,
> {
    let mut eseed = Zeroizing::new([0u8; 64]);
    fill_random(&mut *eseed)?;
    let res = xwing_encapsulate_deterministic(pk, &eseed);
    zeroize_with_fence(&mut *eseed);
    res
}

pub fn xwing_encapsulate_deterministic(
    pk: &[u8; XWING_PUBLIC_KEY_LEN],
    eseed: &[u8; 64],
) -> Result<
    (
        [u8; XWING_CIPHERTEXT_LEN],
        Zeroizing<[u8; XWING_SHARED_SECRET_LEN]>,
    ),
    CoreError,
> {
    let pk_x: &[u8; X25519_KEY_LEN] = pk[MLKEM768_EK_LEN..]
        .try_into()
        .map_err(|_| CoreError::InvalidPublicKeyBundle)?;

    let mut ek_x_bytes = Zeroizing::new([0u8; 32]);
    ek_x_bytes.copy_from_slice(&eseed[32..64]);
    let ek_x = X25519Secret::from(*ek_x_bytes);
    zeroize_with_fence(&mut *ek_x_bytes);
    let ss_x_check = Zeroizing::new(
        *ek_x
            .diffie_hellman(&X25519PublicKey::from(*pk_x))
            .as_bytes(),
    );
    if bool::from(ss_x_check.ct_eq(&[0u8; 32])) {
        return Err(CoreError::LowOrderSharedSecret);
    }

    let xwing_ek = XWingEncapKey::new(pk.into()).map_err(|_| CoreError::InvalidPublicKeyBundle)?;
    let (ct_arr, ss_arr) = xwing_ek.encapsulate_deterministic(eseed.into());

    let mut ct = [0u8; XWING_CIPHERTEXT_LEN];
    ct.copy_from_slice(ct_arr.as_slice());

    let mut ss = Zeroizing::new([0u8; XWING_SHARED_SECRET_LEN]);
    ss.copy_from_slice(ss_arr.as_slice());

    Ok((ct, ss))
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXLOWER;

    use super::*;

    #[test]
    fn xwing_roundtrip_and_tamper_rejection() {
        let sk = XWingSecretKey::generate().unwrap();
        let (ct, ss_enc) = xwing_encapsulate(sk.public_key_bytes()).unwrap();
        let ss_dec = sk.decapsulate(&ct).unwrap();
        assert_eq!(*ss_enc, *ss_dec);

        let mut bad_ct_m = ct;
        bad_ct_m[0] ^= 0xFF;
        let ss_bad_m = sk.decapsulate(&bad_ct_m).unwrap();
        assert_ne!(*ss_bad_m, *ss_enc);

        let mut bad_ct_x = ct;
        bad_ct_x[MLKEM768_CT_LEN] ^= 0x01;
        let ss_bad_x = sk.decapsulate(&bad_ct_x).unwrap();
        assert_ne!(*ss_bad_x, *ss_enc);

        let mut zero_ct_x = ct;
        zero_ct_x[MLKEM768_CT_LEN..].fill(0);
        assert_eq!(
            sk.decapsulate(&zero_ct_x),
            Err(CoreError::LowOrderSharedSecret)
        );
    }

    #[test]
    fn xwing_deterministic_cross_language_reference_vectors() {
        use sha2::{Digest as Sha2Digest, Sha256};

        let seed = Zeroizing::new([0x42u8; 32]);
        let sk = XWingSecretKey::from_seed(seed);
        let eseed = [0x99u8; 64];
        let (ct, ss_enc) = xwing_encapsulate_deterministic(sk.public_key_bytes(), &eseed).unwrap();
        let ss_dec = sk.decapsulate(&ct).unwrap();
        assert_eq!(*ss_enc, *ss_dec);
        assert_eq!(
            HEXLOWER.encode(&Sha256::digest(sk.public_key_bytes())),
            "7d710330a772125b75ce0175d359fb345afef6fa87a47596ccd75116ffb61056"
        );
        assert_eq!(
            HEXLOWER.encode(&Sha256::digest(ct)),
            "c7d6f860fe193754a10172dee072543fbeeaf025cedc3dc728e9d92f5d425fb3"
        );
        assert_eq!(
            HEXLOWER.encode(&*ss_enc),
            "5233375b10fde1df18b27e1994494e5340525e9af6feb7fd688e2dcbcb7432d7"
        );
    }
}
