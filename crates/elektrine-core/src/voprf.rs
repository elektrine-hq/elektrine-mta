use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crypto_bigint::modular::ConstMontyForm;
use crypto_bigint::{NonZero, U4096, const_monty_params};
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CoreError, fill_random, zeroize_with_fence};

pub const VOPRF_ELEMENT_LEN: usize = 512;

pub const VOPRF_ELEMENT_HEX_LEN: usize = 1024;

pub const VOPRF_WIDE_SCALAR_SAMPLE_LEN: usize = 528;

const_monty_params!(
    Rfc3526Group16ModP,
    U4096,
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
     020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
     4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
     EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\
     98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\
     9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
     E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\
     3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33\
     A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7\
     ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864\
     D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2\
     08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7\
     88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8\
     DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2\
     233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9\
     93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"
);

const_monty_params!(
    Rfc3526Group16OrderQ,
    U4096,
    "7FFFFFFFFFFFFFFFE487ED5110B4611A62633145C06E0E68948127044533E63A\
     0105DF531D89CD9128A5043CC71A026EF7CA8CD9E69D218D98158536F92F8A1B\
     A7F09AB6B6A8E122F242DABB312F3F637A262174D31BF6B585FFAE5B7A035BF6\
     F71C35FDAD44CFD2D74F9208BE258FF324943328F6722D9EE1003E5C50B1DF82\
     CC6D241B0E2AE9CD348B1FD47E9267AFC1B2AE91EE51D6CB0E3179AB1042A95D\
     CF6A9483B84B4B36B3861AA7255E4C0278BA3604650C10BE19482F23171B671D\
     F1CF3B960C074301CD93C1D17603D147DAE2AEF837A62964EF15E5FB4AAC0B8C\
     1CCAA4BE754AB5728AE9130C4C7D02880AB9472D45556216D6998B8682283D19\
     D42A90D5EF8E5D32767DC2822C6DF785457538ABAE83063ED9CB87C2D370F263\
     D5FAD7466D8499EB8F464A702512B0CEE771E9130D697735F897FD036CC50432\
     6C3B01399F643532290F958C0BBD90065DF08BABBD30AEB63B84C4605D6CA371\
     047127D03A72D598A1EDADFE707E884725C16890549084008D391E0953C3F36B\
     C438CD085EDD2D934CE1938C357A711E0D4A341A5B0A85ED12C1F4E5156A2674\
     6DDDE16D826F477C97477E0A0FDF6553143E2CA3A735E02ECCD94B27D04861D1\
     119DD0C328ADF3F68FB094B867716BD7DC0DEEBB10B8240E68034893EAD82D54\
     C9DA754C46C7EEE0C37FDBEE48536047A6FA1AE49A0318CCFFFFFFFFFFFFFFFF"
);

type ModP = ConstMontyForm<Rfc3526Group16ModP, { U4096::LIMBS }>;
type ModQ = ConstMontyForm<Rfc3526Group16OrderQ, { U4096::LIMBS }>;

pub const MODP_4096_P: U4096 = *ModP::MODULUS.as_ref();

pub const MODP_4096_P_MINUS_1: U4096 = MODP_4096_P.wrapping_sub(&U4096::ONE);

pub const MODP_4096_Q: U4096 = *ModQ::MODULUS.as_ref();

pub const MODP_4096_Q_MINUS_1: U4096 = MODP_4096_Q.wrapping_sub(&U4096::ONE);

pub const MODP_4096_GENERATOR_QR: U4096 = U4096::from_u8(4);

#[inline]
fn uint4096_to_be_512(val: &U4096) -> [u8; VOPRF_ELEMENT_LEN] {
    let encoded = val.to_be_bytes();
    let mut out = [0u8; VOPRF_ELEMENT_LEN];
    out.copy_from_slice(encoded.as_slice());
    out
}

fn parse_and_validate_qp_element(elem_be: &[u8; VOPRF_ELEMENT_LEN]) -> Result<ModP, CoreError> {
    let mut elem = U4096::from_be_slice(elem_be);
    if elem <= U4096::ONE || elem >= MODP_4096_P_MINUS_1 {
        zeroize_with_fence(&mut elem);
        return Err(CoreError::InvalidVoprfElement);
    }

    let mut elem_mont = ModP::new(&elem);
    zeroize_with_fence(&mut elem);

    let subgroup_check = elem_mont.pow(&MODP_4096_Q).retrieve();
    if !bool::from(
        subgroup_check
            .to_be_bytes()
            .as_slice()
            .ct_eq(U4096::ONE.to_be_bytes().as_slice()),
    ) {
        zeroize_with_fence(&mut elem_mont);
        return Err(CoreError::InvalidVoprfElement);
    }

    Ok(elem_mont)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MonarchOracleNodeKey {
    scalar_k: U4096,
    #[zeroize(skip)]
    node_id: u16,
    #[zeroize(skip)]
    public_key_be: [u8; VOPRF_ELEMENT_LEN],
    #[zeroize(skip)]
    canary_hex: String,
}

impl fmt::Debug for MonarchOracleNodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonarchOracleNodeKey")
            .field("node_id", &self.node_id)
            .field("canary_hex", &self.canary_hex)
            .field("scalar_k", &"[REDACTED-4096BIT]")
            .finish()
    }
}

impl MonarchOracleNodeKey {
    pub fn from_secret_seed(seed: &[u8], node_id: u16) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"elektrine-monarch-voprf-salt-v1"), seed);
        let info = format!("elektrine-monarch-voprf-scalar-v1:{node_id}");
        let mut okm64 = Zeroizing::new([0u8; 64]);
        hk.expand(info.as_bytes(), &mut *okm64)
            .expect("64-byte HKDF-SHA256 expansion is always valid");

        let mut wide_be = Zeroizing::new([0u8; VOPRF_ELEMENT_LEN]);
        wide_be[VOPRF_ELEMENT_LEN - 64..].copy_from_slice(&*okm64);
        zeroize_with_fence(&mut *okm64);

        let mut u_scalar = U4096::from_be_slice(&*wide_be);
        zeroize_with_fence(&mut *wide_be);

        let q_minus_1_nz = NonZero::new(MODP_4096_Q_MINUS_1).expect("q - 1 is non-zero");
        let mut rem = u_scalar.rem(&q_minus_1_nz);
        zeroize_with_fence(&mut u_scalar);
        let k = rem.wrapping_add(&U4096::ONE);
        zeroize_with_fence(&mut rem);

        Self::from_validated_scalar(k, node_id)
    }

    pub fn from_raw_scalar_be(
        scalar_512: &[u8; VOPRF_ELEMENT_LEN],
        node_id: u16,
    ) -> Result<Self, CoreError> {
        let mut k = U4096::from_be_slice(scalar_512);
        if k < U4096::ONE || k >= MODP_4096_Q {
            zeroize_with_fence(&mut k);
            return Err(CoreError::InvalidVoprfScalar);
        }
        Ok(Self::from_validated_scalar(k, node_id))
    }

    fn from_validated_scalar(scalar_k: U4096, node_id: u16) -> Self {
        let g_mont = ModP::new(&MODP_4096_GENERATOR_QR);
        let mut pk_mont = g_mont.pow(&scalar_k);
        let mut pk_uint = pk_mont.retrieve();
        zeroize_with_fence(&mut pk_mont);

        let public_key_be = uint4096_to_be_512(&pk_uint);
        zeroize_with_fence(&mut pk_uint);

        let canary_hex = compute_monarch_pubkey_canary_hex(&public_key_be);

        Self {
            scalar_k,
            node_id,
            public_key_be,
            canary_hex,
        }
    }

    #[inline]
    pub const fn node_id(&self) -> u16 {
        self.node_id
    }

    #[inline]
    pub fn canary_hex(&self) -> &str {
        &self.canary_hex
    }

    #[inline]
    pub const fn public_key_be(&self) -> &[u8; VOPRF_ELEMENT_LEN] {
        &self.public_key_be
    }

    pub fn to_scalar_be_zeroizing(&self) -> Zeroizing<[u8; VOPRF_ELEMENT_LEN]> {
        Zeroizing::new(uint4096_to_be_512(&self.scalar_k))
    }

    pub fn evaluate(
        &self,
        blinded_512: &[u8; VOPRF_ELEMENT_LEN],
    ) -> Result<[u8; VOPRF_ELEMENT_LEN], CoreError> {
        let mut b_mont = parse_and_validate_qp_element(blinded_512)?;
        let mut z_mont = b_mont.pow(&self.scalar_k);
        zeroize_with_fence(&mut b_mont);

        let mut z_uint = z_mont.retrieve();
        zeroize_with_fence(&mut z_mont);

        let out = uint4096_to_be_512(&z_uint);
        zeroize_with_fence(&mut z_uint);
        Ok(out)
    }

    pub fn evaluate_batch_with_dleq(
        &self,
        blinded_batch: &[[u8; VOPRF_ELEMENT_LEN]],
    ) -> Result<(Vec<[u8; VOPRF_ELEMENT_LEN]>, VoprfDleqProof), CoreError> {
        if blinded_batch.is_empty() {
            return Err(CoreError::InvalidVoprfElement);
        }

        let mut evaluated_batch = Vec::with_capacity(blinded_batch.len());
        let mut b_monts = Vec::with_capacity(blinded_batch.len());
        let mut z_monts = Vec::with_capacity(blinded_batch.len());

        for b_be in blinded_batch {
            let b_mont = parse_and_validate_qp_element(b_be)?;
            let z_mont = b_mont.pow(&self.scalar_k);
            let mut z_uint = z_mont.retrieve();
            let z_be = uint4096_to_be_512(&z_uint);
            zeroize_with_fence(&mut z_uint);
            b_monts.push(b_mont);
            z_monts.push(z_mont);
            evaluated_batch.push(z_be);
        }

        let (m_mont, z_comp_mont) = compute_dleq_composites(
            &self.public_key_be,
            blinded_batch,
            &evaluated_batch,
            &b_monts,
            &z_monts,
        );
        let m_be = uint4096_to_be_512(&m_mont.retrieve());
        let z_comp_be = uint4096_to_be_512(&z_comp_mont.retrieve());

        let mut r_be = sample_nonzero_scalar_mod_q()?;
        let mut r_uint = U4096::from_be_slice(&*r_be);
        zeroize_with_fence(&mut *r_be);

        let g_mont = ModP::new(&MODP_4096_GENERATOR_QR);
        let t2_be = uint4096_to_be_512(&g_mont.pow(&r_uint).retrieve());
        let t3_be = uint4096_to_be_512(&m_mont.pow(&r_uint).retrieve());

        let c = compute_dleq_challenge(&self.public_key_be, &m_be, &z_comp_be, &t2_be, &t3_be);
        let mut c_padded = [0u8; VOPRF_ELEMENT_LEN];
        c_padded[VOPRF_ELEMENT_LEN - 32..].copy_from_slice(&c);
        let c_mod_q = ModQ::new(&U4096::from_be_slice(&c_padded));
        let mut r_mod_q = ModQ::new(&r_uint);
        let mut k_mod_q = ModQ::new(&self.scalar_k);
        let s_mod_q = r_mod_q + (c_mod_q * k_mod_q);
        let s_be = uint4096_to_be_512(&s_mod_q.retrieve());

        zeroize_with_fence(&mut r_uint);
        zeroize_with_fence(&mut r_mod_q);
        zeroize_with_fence(&mut k_mod_q);

        Ok((evaluated_batch, VoprfDleqProof { c, s: s_be }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoprfDleqProof {
    pub c: [u8; 32],
    pub s: [u8; VOPRF_ELEMENT_LEN],
}

fn compute_dleq_composites(
    public_key_be: &[u8; VOPRF_ELEMENT_LEN],
    blinded_batch: &[[u8; VOPRF_ELEMENT_LEN]],
    evaluated_batch: &[[u8; VOPRF_ELEMENT_LEN]],
    b_monts: &[ModP],
    z_monts: &[ModP],
) -> (ModP, ModP) {
    if blinded_batch.len() == 1 {
        return (b_monts[0], z_monts[0]);
    }
    let mut seed_hasher = Sha256::new();
    seed_hasher.update(b"elektrine-monarch-dleq-seed-v1:");
    seed_hasher.update(public_key_be);
    seed_hasher.update((blinded_batch.len() as u32).to_be_bytes());
    for (b, z) in blinded_batch.iter().zip(evaluated_batch.iter()) {
        seed_hasher.update(b);
        seed_hasher.update(z);
    }
    let seed = seed_hasher.finalize();

    let mut m_acc = ModP::ONE;
    let mut z_acc = ModP::ONE;
    for (idx, ((b_be, z_be), (b_mont, z_mont))) in blinded_batch
        .iter()
        .zip(evaluated_batch.iter())
        .zip(b_monts.iter().zip(z_monts.iter()))
        .enumerate()
    {
        let mut dh = Sha256::new();
        dh.update(b"elektrine-monarch-dleq-di-v1:");
        dh.update(seed);
        dh.update((idx as u16).to_be_bytes());
        dh.update(b_be);
        dh.update(z_be);
        let d_digest = dh.finalize();
        let mut d_padded = [0u8; VOPRF_ELEMENT_LEN];
        d_padded[VOPRF_ELEMENT_LEN - 32..].copy_from_slice(&d_digest);
        let mut d_uint = U4096::from_be_slice(&d_padded);
        if d_uint == U4096::ZERO {
            d_uint = U4096::ONE;
        }
        m_acc *= b_mont.pow(&d_uint);
        z_acc *= z_mont.pow(&d_uint);
    }
    (m_acc, z_acc)
}

fn compute_dleq_challenge(
    public_key_be: &[u8; VOPRF_ELEMENT_LEN],
    m_be: &[u8; VOPRF_ELEMENT_LEN],
    z_be: &[u8; VOPRF_ELEMENT_LEN],
    t2_be: &[u8; VOPRF_ELEMENT_LEN],
    t3_be: &[u8; VOPRF_ELEMENT_LEN],
) -> [u8; 32] {
    let g_be = uint4096_to_be_512(&MODP_4096_GENERATOR_QR);
    let mut hasher = Sha256::new();
    hasher.update(b"elektrine-monarch-dleq-c-v1:");
    hasher.update(g_be);
    hasher.update(public_key_be);
    hasher.update(m_be);
    hasher.update(z_be);
    hasher.update(t2_be);
    hasher.update(t3_be);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn verify_voprf_dleq_batch(
    public_key_be: &[u8; VOPRF_ELEMENT_LEN],
    blinded_batch: &[[u8; VOPRF_ELEMENT_LEN]],
    evaluated_batch: &[[u8; VOPRF_ELEMENT_LEN]],
    proof: &VoprfDleqProof,
) -> Result<(), CoreError> {
    if blinded_batch.is_empty() || blinded_batch.len() != evaluated_batch.len() {
        return Err(CoreError::InvalidVoprfElement);
    }
    let y_mont = parse_and_validate_qp_element(public_key_be)?;

    let s_uint = U4096::from_be_slice(&proof.s);
    if s_uint == U4096::ZERO || s_uint >= MODP_4096_Q {
        return Err(CoreError::InvalidVoprfElement);
    }

    let mut b_monts = Vec::with_capacity(blinded_batch.len());
    let mut z_monts = Vec::with_capacity(evaluated_batch.len());
    for (b_be, z_be) in blinded_batch.iter().zip(evaluated_batch.iter()) {
        if bool::from(b_be.ct_eq(z_be)) {
            return Err(CoreError::InvalidVoprfElement);
        }
        b_monts.push(parse_and_validate_qp_element(b_be)?);
        z_monts.push(parse_and_validate_qp_element(z_be)?);
    }

    let (m_mont, z_comp_mont) = compute_dleq_composites(
        public_key_be,
        blinded_batch,
        evaluated_batch,
        &b_monts,
        &z_monts,
    );
    let m_be = uint4096_to_be_512(&m_mont.retrieve());
    let z_comp_be = uint4096_to_be_512(&z_comp_mont.retrieve());

    let mut c_padded = [0u8; VOPRF_ELEMENT_LEN];
    c_padded[VOPRF_ELEMENT_LEN - 32..].copy_from_slice(&proof.c);
    let c_uint = U4096::from_be_slice(&c_padded);
    if c_uint == U4096::ZERO || c_uint >= MODP_4096_Q {
        return Err(CoreError::InvalidVoprfElement);
    }
    let neg_c = MODP_4096_Q.wrapping_sub(&c_uint);

    let g_mont = ModP::new(&MODP_4096_GENERATOR_QR);
    let t2_mont = g_mont.pow(&s_uint) * y_mont.pow(&neg_c);
    let t3_mont = m_mont.pow(&s_uint) * z_comp_mont.pow(&neg_c);
    let t2_be = uint4096_to_be_512(&t2_mont.retrieve());
    let t3_be = uint4096_to_be_512(&t3_mont.retrieve());

    let expected_c = compute_dleq_challenge(public_key_be, &m_be, &z_comp_be, &t2_be, &t3_be);
    if !bool::from(expected_c.ct_eq(&proof.c)) {
        return Err(CoreError::InvalidVoprfElement);
    }
    Ok(())
}

pub fn compute_monarch_pubkey_canary_hex(public_key_512: &[u8; VOPRF_ELEMENT_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"elektrine-monarch-canary-v1:");
    hasher.update(public_key_512);
    let digest = hasher.finalize();
    HEXLOWER.encode(&digest[..8])
}

pub fn derive_monarch_siv_key_from_seed(seed: &[u8]) -> Zeroizing<[u8; 64]> {
    let hk = Hkdf::<Sha256>::new(Some(b"elektrine-monarch-voprf-salt-v1"), seed);
    let mut out = Zeroizing::new([0u8; 64]);
    hk.expand(b"elektrine-monarch-siv-key-v1", &mut *out)
        .expect("64-byte HKDF-SHA256 output is always valid");
    out
}

pub fn compute_monarch_siv_canary_hex(siv_key: &[u8; 64]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"elektrine-monarch-siv-canary-v1:");
    hasher.update(siv_key);
    let digest = hasher.finalize();
    HEXLOWER.encode(&digest[..8])
}

#[inline]
fn reduce_wide_bytes_mod_p(wide_be: &[u8; VOPRF_WIDE_SCALAR_SAMPLE_LEN]) -> ModP {
    const TWO_POW_64_UINT: U4096 = U4096::ONE.shl_vartime(64);
    let two_pow_64 = ModP::new(&TWO_POW_64_UINT);
    let mut acc = ModP::ZERO;

    for &limb_bytes in wide_be.as_chunks::<8>().0 {
        let mut limb_copy = limb_bytes;
        let mut limb = u64::from_be_bytes(limb_copy);
        zeroize_with_fence(&mut limb_copy);

        let mut limb_uint = U4096::from_u64(limb);
        zeroize_with_fence(&mut limb);

        let mut limb_mont = ModP::new(&limb_uint);
        zeroize_with_fence(&mut limb_uint);

        acc = acc.mul(&two_pow_64).add(&limb_mont);
        zeroize_with_fence(&mut limb_mont);
    }

    acc
}

pub fn hash_to_group_qp(input: &[u8]) -> [u8; VOPRF_ELEMENT_LEN] {
    let hk = Hkdf::<Sha256>::new(Some(b"elektrine-monarch-voprf-h1-salt-v2"), input);
    let mut okm528 = Zeroizing::new([0u8; VOPRF_WIDE_SCALAR_SAMPLE_LEN]);
    hk.expand(b"elektrine-monarch-voprf-h1-expand-v2", &mut *okm528)
        .expect("528-byte HKDF-SHA256 expansion is always valid");

    let mut reduced_mont = reduce_wide_bytes_mod_p(&okm528);
    zeroize_with_fence(&mut *okm528);

    let mut u_val = reduced_mont.retrieve();
    zeroize_with_fence(&mut reduced_mont);

    let mut base = if u_val <= U4096::ONE || u_val >= MODP_4096_P_MINUS_1 {
        U4096::from_u8(2)
    } else {
        u_val
    };
    zeroize_with_fence(&mut u_val);

    let base_mont = ModP::new(&base);
    zeroize_with_fence(&mut base);
    let h_mont = base_mont.square();
    let h_uint = h_mont.retrieve();
    uint4096_to_be_512(&h_uint)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VoprfClientBlindState {
    r_inv_mod_q: U4096,
}

impl fmt::Debug for VoprfClientBlindState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VoprfClientBlindState([REDACTED])")
    }
}

pub fn sample_uniform_mod_q() -> Result<ModQ, CoreError> {
    let mut rnd = Zeroizing::new([0u8; VOPRF_WIDE_SCALAR_SAMPLE_LEN]);
    fill_random(&mut *rnd)?;
    let out = reduce_wide_bytes_mod_q(&rnd);
    zeroize_with_fence(&mut *rnd);
    Ok(out)
}

#[inline]
fn reduce_wide_bytes_mod_q(wide_be: &[u8; VOPRF_WIDE_SCALAR_SAMPLE_LEN]) -> ModQ {
    const TWO_POW_64_UINT: U4096 = U4096::ONE.shl_vartime(64);
    let two_pow_64 = ModQ::new(&TWO_POW_64_UINT);
    let mut acc = ModQ::ZERO;

    for &limb_bytes in wide_be.as_chunks::<8>().0 {
        let mut limb_copy = limb_bytes;
        let mut limb = u64::from_be_bytes(limb_copy);
        zeroize_with_fence(&mut limb_copy);

        let mut limb_uint = U4096::from_u64(limb);
        zeroize_with_fence(&mut limb);

        let mut limb_mont = ModQ::new(&limb_uint);
        zeroize_with_fence(&mut limb_uint);

        acc = acc.mul(&two_pow_64).add(&limb_mont);
        zeroize_with_fence(&mut limb_mont);
    }

    acc
}

pub fn sample_nonzero_scalar_mod_q() -> Result<Zeroizing<[u8; VOPRF_ELEMENT_LEN]>, CoreError> {
    const ZERO_512: [u8; VOPRF_ELEMENT_LEN] = [0u8; VOPRF_ELEMENT_LEN];
    for _ in 0..8 {
        let mut elem_mont = sample_uniform_mod_q()?;
        let mut elem_uint = elem_mont.retrieve();
        zeroize_with_fence(&mut elem_mont);

        let mut out = Zeroizing::new(uint4096_to_be_512(&elem_uint));
        zeroize_with_fence(&mut elem_uint);

        if !bool::from(out.as_slice().ct_eq(&ZERO_512)) {
            return Ok(out);
        }
        zeroize_with_fence(&mut *out);
    }
    Err(CoreError::EntropyUnavailable)
}

pub fn voprf_client_blind(
    input: &[u8],
) -> Result<([u8; VOPRF_ELEMENT_LEN], VoprfClientBlindState), CoreError> {
    let mut r_be = sample_nonzero_scalar_mod_q()?;
    let res = voprf_client_blind_with_scalar(input, &r_be);
    zeroize_with_fence(&mut *r_be);
    res
}

pub fn voprf_client_blind_with_scalar(
    input: &[u8],
    r_scalar_512: &[u8; VOPRF_ELEMENT_LEN],
) -> Result<([u8; VOPRF_ELEMENT_LEN], VoprfClientBlindState), CoreError> {
    let mut r = U4096::from_be_slice(r_scalar_512);
    if r < U4096::ONE || r >= MODP_4096_Q {
        zeroize_with_fence(&mut r);
        return Err(CoreError::InvalidVoprfScalar);
    }

    let r_mod_q = ModQ::new(&r);
    let inv_opt: Option<ModQ> = r_mod_q.invert().into();
    let Some(r_inv_mont) = inv_opt else {
        zeroize_with_fence(&mut r);
        return Err(CoreError::InvalidVoprfScalar);
    };
    let r_inv_mod_q = r_inv_mont.retrieve();

    let h_be = hash_to_group_qp(input);
    let h_mont = parse_and_validate_qp_element(&h_be)?;
    let mut b_mont = h_mont.pow(&r);
    zeroize_with_fence(&mut r);

    let mut b_uint = b_mont.retrieve();
    zeroize_with_fence(&mut b_mont);
    let blinded_be = uint4096_to_be_512(&b_uint);
    zeroize_with_fence(&mut b_uint);

    Ok((blinded_be, VoprfClientBlindState { r_inv_mod_q }))
}

pub fn voprf_client_unblind_element(
    state: &VoprfClientBlindState,
    evaluated_512: &[u8; VOPRF_ELEMENT_LEN],
) -> Result<Zeroizing<[u8; VOPRF_ELEMENT_LEN]>, CoreError> {
    let mut z_mont = parse_and_validate_qp_element(evaluated_512)?;
    let mut n_mont = z_mont.pow(&state.r_inv_mod_q);
    zeroize_with_fence(&mut z_mont);

    let mut n_uint = n_mont.retrieve();
    zeroize_with_fence(&mut n_mont);
    let n_be = Zeroizing::new(uint4096_to_be_512(&n_uint));
    zeroize_with_fence(&mut n_uint);
    Ok(n_be)
}

pub fn voprf_finalize_output(
    input: &[u8],
    unblinded_element_512: &[u8; VOPRF_ELEMENT_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"elektrine-monarch-voprf-h2-v1:");
    hasher.update((input.len() as u64).to_be_bytes());
    hasher.update(input);
    hasher.update(unblinded_element_512);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

pub fn voprf_client_unblind_and_finalize(
    input: &[u8],
    state: &VoprfClientBlindState,
    evaluated_512: &[u8; VOPRF_ELEMENT_LEN],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let n_be = voprf_client_unblind_element(state, evaluated_512)?;
    Ok(voprf_finalize_output(input, &n_be))
}

pub type ShamirScalarShare = (u16, Zeroizing<[u8; VOPRF_ELEMENT_LEN]>);

pub fn shamir_split_scalar_mod_q(
    secret_k_be: &[u8; VOPRF_ELEMENT_LEN],
    threshold: usize,
    node_ids: &[u16],
) -> Result<Vec<ShamirScalarShare>, CoreError> {
    if threshold == 0 || node_ids.len() < threshold {
        return Err(CoreError::InvalidVoprfScalar);
    }
    for (idx, &id) in node_ids.iter().enumerate() {
        if id == 0 || node_ids[..idx].contains(&id) {
            return Err(CoreError::InvalidVoprfScalar);
        }
    }

    let mut k = U4096::from_be_slice(secret_k_be);
    if k < U4096::ONE || k >= MODP_4096_Q {
        zeroize_with_fence(&mut k);
        return Err(CoreError::InvalidVoprfScalar);
    }

    let mut coeffs: Vec<ModQ> = Vec::with_capacity(threshold);
    coeffs.push(ModQ::new(&k));
    zeroize_with_fence(&mut k);

    for _ in 1..threshold {
        match sample_uniform_mod_q() {
            Ok(c) => coeffs.push(c),
            Err(e) => {
                for mut prev in coeffs {
                    zeroize_with_fence(&mut prev);
                }
                return Err(e);
            }
        }
    }

    let mut shares = Vec::with_capacity(node_ids.len());
    for &node_id in node_ids {
        let x = ModQ::new(&U4096::from_u16(node_id));
        let mut acc = ModQ::ZERO;
        for coeff in coeffs.iter().rev() {
            acc = acc.mul(&x).add(coeff);
        }
        let mut share_uint = acc.retrieve();
        if share_uint == U4096::ZERO {
            for mut c in coeffs {
                zeroize_with_fence(&mut c);
            }
            return Err(CoreError::InvalidVoprfScalar);
        }
        let share_be = Zeroizing::new(uint4096_to_be_512(&share_uint));
        zeroize_with_fence(&mut share_uint);
        shares.push((node_id, share_be));
    }

    for mut c in coeffs {
        zeroize_with_fence(&mut c);
    }

    Ok(shares)
}

pub fn combine_additive_scalars_mod_q(
    scalars: &[[u8; VOPRF_ELEMENT_LEN]],
) -> Result<Zeroizing<[u8; VOPRF_ELEMENT_LEN]>, CoreError> {
    if scalars.is_empty() {
        return Err(CoreError::InvalidVoprfScalar);
    }

    let mut acc = ModQ::ZERO;
    for raw in scalars {
        let mut k = U4096::from_be_slice(raw);
        if k < U4096::ONE || k >= MODP_4096_Q {
            zeroize_with_fence(&mut k);
            zeroize_with_fence(&mut acc);
            return Err(CoreError::InvalidVoprfScalar);
        }
        let mut term = ModQ::new(&k);
        zeroize_with_fence(&mut k);
        acc = acc.add(&term);
        zeroize_with_fence(&mut term);
    }

    let mut out_uint = acc.retrieve();
    zeroize_with_fence(&mut acc);
    if out_uint < U4096::ONE || out_uint >= MODP_4096_Q {
        zeroize_with_fence(&mut out_uint);
        return Err(CoreError::InvalidVoprfScalar);
    }
    let out = Zeroizing::new(uint4096_to_be_512(&out_uint));
    zeroize_with_fence(&mut out_uint);
    Ok(out)
}

pub fn split_additive_scalars_mod_q(
    secret_k_be: &[u8; VOPRF_ELEMENT_LEN],
    node_ids: &[u16],
) -> Result<Vec<ShamirScalarShare>, CoreError> {
    if node_ids.is_empty() {
        return Err(CoreError::InvalidVoprfScalar);
    }
    for (idx, &id) in node_ids.iter().enumerate() {
        if id == 0 || node_ids[..idx].contains(&id) {
            return Err(CoreError::InvalidVoprfScalar);
        }
    }

    let mut k = U4096::from_be_slice(secret_k_be);
    if k < U4096::ONE || k >= MODP_4096_Q {
        zeroize_with_fence(&mut k);
        return Err(CoreError::InvalidVoprfScalar);
    }
    let mut remaining = ModQ::new(&k);
    zeroize_with_fence(&mut k);

    let mut shares = Vec::with_capacity(node_ids.len());
    for &node_id in &node_ids[..node_ids.len() - 1] {
        let mut r = loop {
            match sample_uniform_mod_q() {
                Ok(val) => {
                    let check = val.retrieve();
                    if check >= U4096::ONE && check < MODP_4096_Q {
                        break val;
                    }
                }
                Err(e) => {
                    zeroize_with_fence(&mut remaining);
                    return Err(e);
                }
            }
        };
        remaining = remaining.sub(&r);
        let mut r_uint = r.retrieve();
        zeroize_with_fence(&mut r);
        let share_be = Zeroizing::new(uint4096_to_be_512(&r_uint));
        zeroize_with_fence(&mut r_uint);
        shares.push((node_id, share_be));
    }

    let mut last_uint = remaining.retrieve();
    zeroize_with_fence(&mut remaining);
    if last_uint < U4096::ONE || last_uint >= MODP_4096_Q {
        zeroize_with_fence(&mut last_uint);
        return Err(CoreError::InvalidVoprfScalar);
    }
    let last_be = Zeroizing::new(uint4096_to_be_512(&last_uint));
    zeroize_with_fence(&mut last_uint);
    shares.push((node_ids[node_ids.len() - 1], last_be));

    Ok(shares)
}

pub fn shamir_reconstruct_scalar_mod_q(
    shares: &[(u16, [u8; VOPRF_ELEMENT_LEN])],
) -> Result<Zeroizing<[u8; VOPRF_ELEMENT_LEN]>, CoreError> {
    if shares.is_empty() {
        return Err(CoreError::InvalidVoprfScalar);
    }
    for (idx, &(id, _)) in shares.iter().enumerate() {
        if id == 0 || shares[..idx].iter().any(|&(prev, _)| prev == id) {
            return Err(CoreError::InvalidVoprfScalar);
        }
    }

    let mut validated: Vec<(ModQ, ModQ)> = Vec::with_capacity(shares.len());
    for &(node_id, ref s_be) in shares {
        let mut s_uint = U4096::from_be_slice(s_be);
        if s_uint < U4096::ONE || s_uint >= MODP_4096_Q {
            zeroize_with_fence(&mut s_uint);
            for (_, mut prev_s) in validated {
                zeroize_with_fence(&mut prev_s);
            }
            return Err(CoreError::InvalidVoprfScalar);
        }
        let s_mod = ModQ::new(&s_uint);
        zeroize_with_fence(&mut s_uint);
        validated.push((ModQ::new(&U4096::from_u16(node_id)), s_mod));
    }

    let mut acc = ModQ::ZERO;
    for i in 0..validated.len() {
        let (x_i, ref y_i) = validated[i];
        let mut num = ModQ::ONE;
        let mut den = ModQ::ONE;
        for (j, &(x_j, _)) in validated.iter().enumerate() {
            if i == j {
                continue;
            }
            num = num.mul(&x_j.neg());
            den = den.mul(&x_i.sub(&x_j));
        }
        let inv_opt: Option<ModQ> = den.invert().into();
        let Some(den_inv) = inv_opt else {
            for (_, mut prev_s) in validated {
                zeroize_with_fence(&mut prev_s);
            }
            zeroize_with_fence(&mut acc);
            return Err(CoreError::InvalidVoprfScalar);
        };
        let mut lambda_i = num.mul(&den_inv);
        let mut term = y_i.mul(&lambda_i);
        zeroize_with_fence(&mut lambda_i);
        acc = acc.add(&term);
        zeroize_with_fence(&mut term);
    }

    for (_, mut prev_s) in validated {
        zeroize_with_fence(&mut prev_s);
    }

    let mut out_uint = acc.retrieve();
    zeroize_with_fence(&mut acc);
    if out_uint < U4096::ONE || out_uint >= MODP_4096_Q {
        zeroize_with_fence(&mut out_uint);
        return Err(CoreError::InvalidVoprfScalar);
    }
    let out = Zeroizing::new(uint4096_to_be_512(&out_uint));
    zeroize_with_fence(&mut out_uint);
    Ok(out)
}

pub fn voprf_combine_threshold_evaluations(
    partials: &[(u16, [u8; VOPRF_ELEMENT_LEN])],
) -> Result<[u8; VOPRF_ELEMENT_LEN], CoreError> {
    if partials.is_empty() {
        return Err(CoreError::InvalidVoprfElement);
    }
    for (idx, &(id, _)) in partials.iter().enumerate() {
        if id == 0 || partials[..idx].iter().any(|&(prev, _)| prev == id) {
            return Err(CoreError::InvalidVoprfElement);
        }
    }

    let mut validated_partials: Vec<(ModQ, ModP)> = Vec::with_capacity(partials.len());
    for &(node_id, ref z_i_be) in partials {
        let z_i_mont = parse_and_validate_qp_element(z_i_be)?;
        let x_i = ModQ::new(&U4096::from_u16(node_id));
        validated_partials.push((x_i, z_i_mont));
    }

    let mut combined = ModP::ONE;
    for i in 0..validated_partials.len() {
        let (x_i, ref z_i) = validated_partials[i];
        let mut num = ModQ::ONE;
        let mut den = ModQ::ONE;

        for (j, &(x_j, _)) in validated_partials.iter().enumerate() {
            if i == j {
                continue;
            }
            num = num.mul(&x_j.neg());
            den = den.mul(&x_i.sub(&x_j));
        }

        let inv_opt: Option<ModQ> = den.invert().into();
        let Some(den_inv) = inv_opt else {
            return Err(CoreError::InvalidVoprfElement);
        };
        let mut lambda_i = num.mul(&den_inv).retrieve();
        let term = z_i.pow(&lambda_i);
        zeroize_with_fence(&mut lambda_i);
        combined = combined.mul(&term);
    }

    let mut out_uint = combined.retrieve();
    if out_uint <= U4096::ONE || out_uint >= MODP_4096_P_MINUS_1 {
        zeroize_with_fence(&mut out_uint);
        return Err(CoreError::InvalidVoprfElement);
    }
    let out = uint4096_to_be_512(&out_uint);
    zeroize_with_fence(&mut out_uint);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modp_4096_safe_prime_group_invariants() {
        let two_q_plus_one = MODP_4096_Q.shl_vartime(1).wrapping_add(&U4096::ONE);
        assert_eq!(two_q_plus_one, MODP_4096_P);

        let g4 = ModP::new(&MODP_4096_GENERATOR_QR);
        assert_eq!(g4.pow(&MODP_4096_Q).retrieve(), U4096::ONE);

        let qnr5 = ModP::new(&U4096::from_u8(5));
        assert_eq!(qnr5.pow(&MODP_4096_Q).retrieve(), MODP_4096_P_MINUS_1);
    }

    #[test]
    fn monarch_oracle_key_derivation_canary_and_scalar_bounds() {
        let node1 = MonarchOracleNodeKey::from_secret_seed(b"oracle-node-secret-half-b", 1);
        let node1_again = MonarchOracleNodeKey::from_secret_seed(b"oracle-node-secret-half-b", 1);
        let node2 = MonarchOracleNodeKey::from_secret_seed(b"oracle-node-secret-half-b", 2);

        assert_eq!(node1.node_id(), 1);
        assert_eq!(node1.canary_hex().len(), 16);
        assert!(
            node1
                .canary_hex()
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(node1.canary_hex(), node1_again.canary_hex());
        assert_eq!(node1.public_key_be(), node1_again.public_key_be());
        assert_ne!(node1.canary_hex(), node2.canary_hex());

        let mut h = Sha256::new();
        h.update(b"elektrine-monarch-canary-v1:");
        h.update(node1.public_key_be());
        let expected_canary = HEXLOWER.encode(&h.finalize()[..8]);
        assert_eq!(node1.canary_hex(), expected_canary);

        let zero_512 = [0u8; VOPRF_ELEMENT_LEN];
        assert_eq!(
            MonarchOracleNodeKey::from_raw_scalar_be(&zero_512, 1).unwrap_err(),
            CoreError::InvalidVoprfScalar
        );
        let q_512 = uint4096_to_be_512(&MODP_4096_Q);
        assert_eq!(
            MonarchOracleNodeKey::from_raw_scalar_be(&q_512, 1).unwrap_err(),
            CoreError::InvalidVoprfScalar
        );
        let p_minus_1_512 = uint4096_to_be_512(&MODP_4096_P_MINUS_1);
        assert_eq!(
            MonarchOracleNodeKey::from_raw_scalar_be(&p_minus_1_512, 1).unwrap_err(),
            CoreError::InvalidVoprfScalar
        );

        let one_512 = uint4096_to_be_512(&U4096::ONE);
        let k_one = MonarchOracleNodeKey::from_raw_scalar_be(&one_512, 7).expect("k=1 valid");
        assert_eq!(
            k_one.public_key_be(),
            &uint4096_to_be_512(&MODP_4096_GENERATOR_QR)
        );

        let q_minus_1_512 = uint4096_to_be_512(&MODP_4096_Q_MINUS_1);
        assert!(MonarchOracleNodeKey::from_raw_scalar_be(&q_minus_1_512, 7).is_ok());
    }

    #[test]
    fn hash_to_group_qp_is_full_width_uniform_in_qp() {
        let h1 = hash_to_group_qp(b"alice@elektrine.com");
        let h2 = hash_to_group_qp(b"bob@elektrine.com");
        let h3 = hash_to_group_qp(b"");

        assert_ne!(h1, h2);
        assert_ne!(h1, h3);

        for h in [&h1, &h2, &h3] {
            parse_and_validate_qp_element(h).expect("hashed point must be valid QR subgroup elem");
            for (idx, chunk) in h.as_chunks::<64>().0.iter().enumerate() {
                assert!(
                    chunk.iter().any(|&b| b != 0),
                    "64-byte chunk #{idx} of hash_to_group_qp output was all zero (non-uniform leading zeros!)"
                );
            }
        }
    }

    #[test]
    fn voprf_2hashdh_blind_eval_unblind_roundtrip() {
        let oracle = MonarchOracleNodeKey::from_secret_seed(b"monarch-voprf-seed-alpha", 1);
        let input_a = b"alice@elektrine.com";
        let input_b = b"bob@elektrine.com";

        let (blinded_1, state_1) = voprf_client_blind(input_a).expect("blind 1");
        let (blinded_2, state_2) = voprf_client_blind(input_a).expect("blind 2");
        assert_ne!(
            blinded_1, blinded_2,
            "fresh blinding factors must unlink requests"
        );

        let eval_1 = oracle.evaluate(&blinded_1).expect("eval 1");
        let eval_2 = oracle.evaluate(&blinded_2).expect("eval 2");
        assert_ne!(eval_1, eval_2);

        let out_1 =
            voprf_client_unblind_and_finalize(input_a, &state_1, &eval_1).expect("unblind 1");
        let out_2 =
            voprf_client_unblind_and_finalize(input_a, &state_2, &eval_2).expect("unblind 2");
        assert_eq!(
            *out_1, *out_2,
            "unblinded VOPRF output must be deterministic"
        );

        let (blinded_b, state_b) = voprf_client_blind(input_b).expect("blind b");
        let eval_b = oracle.evaluate(&blinded_b).expect("eval b");
        let out_b =
            voprf_client_unblind_and_finalize(input_b, &state_b, &eval_b).expect("unblind b");
        assert_ne!(*out_1, *out_b);
    }

    #[test]
    fn voprf_rejects_out_of_range_and_non_subgroup_elements() {
        let oracle = MonarchOracleNodeKey::from_secret_seed(b"subgroup-defense-seed", 1);

        let invalid_candidates = [
            [0u8; VOPRF_ELEMENT_LEN],
            uint4096_to_be_512(&U4096::ONE),
            uint4096_to_be_512(&MODP_4096_P_MINUS_1),
            uint4096_to_be_512(&MODP_4096_P),
            [0xFFu8; VOPRF_ELEMENT_LEN],
            uint4096_to_be_512(&U4096::from_u8(5)),
            uint4096_to_be_512(&U4096::from_u8(10)),
            uint4096_to_be_512(&MODP_4096_P.wrapping_sub(&U4096::from_u8(2))),
        ];

        for bad in &invalid_candidates {
            assert_eq!(
                oracle.evaluate(bad),
                Err(CoreError::InvalidVoprfElement),
                "must reject invalid or non-QR element"
            );
        }
    }

    #[test]
    fn shamir_2_of_3_threshold_voprf_matches_master() {
        let master = MonarchOracleNodeKey::from_secret_seed(b"monarch-ceremony-master", 1);
        let master_k_be = master.to_scalar_be_zeroizing();

        let shares = shamir_split_scalar_mod_q(&master_k_be, 2, &[1, 2, 3]).expect("2-of-3 split");
        assert_eq!(shares.len(), 3);

        let node_1 = MonarchOracleNodeKey::from_raw_scalar_be(&shares[0].1, 1).unwrap();
        let node_2 = MonarchOracleNodeKey::from_raw_scalar_be(&shares[1].1, 2).unwrap();
        let node_3 = MonarchOracleNodeKey::from_raw_scalar_be(&shares[2].1, 3).unwrap();

        let input = b"sovereign-monarch@elektrine.com";
        let (blinded, state) = voprf_client_blind(input).expect("blind");

        let z_master = master.evaluate(&blinded).expect("master eval");
        let z1 = node_1.evaluate(&blinded).expect("node 1 eval");
        let z2 = node_2.evaluate(&blinded).expect("node 2 eval");
        let z3 = node_3.evaluate(&blinded).expect("node 3 eval");

        assert_ne!(
            z1, z_master,
            "single 1-of-3 share must not equal master evaluation"
        );

        let comb_12 = voprf_combine_threshold_evaluations(&[(1, z1), (2, z2)]).unwrap();
        let comb_13 = voprf_combine_threshold_evaluations(&[(1, z1), (3, z3)]).unwrap();
        let comb_23 = voprf_combine_threshold_evaluations(&[(2, z2), (3, z3)]).unwrap();
        let comb_123 = voprf_combine_threshold_evaluations(&[(1, z1), (2, z2), (3, z3)]).unwrap();

        assert_eq!(comb_12, z_master);
        assert_eq!(comb_13, z_master);
        assert_eq!(comb_23, z_master);
        assert_eq!(comb_123, z_master);

        let final_master = voprf_client_unblind_and_finalize(input, &state, &z_master).unwrap();
        let final_23 = voprf_client_unblind_and_finalize(input, &state, &comb_23).unwrap();
        assert_eq!(*final_master, *final_23);
    }

    fn reconstruct_scalar_lagrange_mod_q(
        shares: &[(u16, [u8; VOPRF_ELEMENT_LEN])],
    ) -> [u8; VOPRF_ELEMENT_LEN] {
        let pts: Vec<(ModQ, ModQ)> = shares
            .iter()
            .map(|&(nid, ref s_be)| {
                let x = ModQ::new(&U4096::from_u16(nid));
                let y = ModQ::new(&U4096::from_be_slice(s_be));
                (x, y)
            })
            .collect();

        let mut secret = ModQ::ZERO;
        for i in 0..pts.len() {
            let (x_i, y_i) = pts[i];
            let mut num = ModQ::ONE;
            let mut den = ModQ::ONE;
            for (j, &(x_j, _)) in pts.iter().enumerate() {
                if i == j {
                    continue;
                }
                num = num.mul(&x_j.neg());
                den = den.mul(&x_i.sub(&x_j));
            }
            let den_inv: Option<ModQ> = den.invert().into();
            let lambda_i = num.mul(&den_inv.expect("distinct non-zero node IDs"));
            secret = secret.add(&y_i.mul(&lambda_i));
        }
        uint4096_to_be_512(&secret.retrieve())
    }

    #[test]
    fn full_width_4224_bit_shamir_shares_and_blinding_scalars() {
        let sampled_k = sample_nonzero_scalar_mod_q().expect("sample full-width scalar");
        let k_uint = U4096::from_be_slice(&*sampled_k);
        assert!(k_uint >= U4096::ONE && k_uint < MODP_4096_Q);
        for window in sampled_k.as_chunks::<64>().0 {
            assert!(
                window.iter().any(|&b| b != 0),
                "every 64-byte slice of a full-width 4095-bit scalar must have non-zero entropy"
            );
        }

        assert_eq!(reduce_wide_bytes_mod_q(&[0u8; 528]).retrieve(), U4096::ZERO);
        let mut wide_q_plus_7 = [0u8; 528];
        let q_be = uint4096_to_be_512(&MODP_4096_Q);
        wide_q_plus_7[16..].copy_from_slice(&q_be);
        let mut carry = 7u16;
        for b in wide_q_plus_7.iter_mut().rev() {
            let sum = u16::from(*b) + carry;
            *b = (sum & 0xFF) as u8;
            carry = sum >> 8;
            if carry == 0 {
                break;
            }
        }
        assert_eq!(
            reduce_wide_bytes_mod_q(&wide_q_plus_7).retrieve(),
            U4096::from_u8(7)
        );

        let seed_512 = MonarchOracleNodeKey::from_secret_seed(b"mon-03-512bit-secret", 1);
        let secret_512 = seed_512.to_scalar_be_zeroizing();
        assert!(
            secret_512[..448].iter().all(|&b| b == 0),
            "precondition: HKDF seed scalar has zero upper 448 bytes"
        );
        let secret_q_minus_1 = Zeroizing::new(uint4096_to_be_512(&MODP_4096_Q_MINUS_1));

        for secret_be in [&*secret_512, &*secret_q_minus_1, &*sampled_k] {
            let shares = shamir_split_scalar_mod_q(secret_be, 3, &[1, 2, 3, 4, 5])
                .expect("3-of-5 full-width Shamir split");
            assert_eq!(shares.len(), 5);

            for (nid, s_be) in &shares {
                let s_uint = U4096::from_be_slice(&**s_be);
                assert!(s_uint >= U4096::ONE && s_uint < MODP_4096_Q);
                for (chunk_idx, chunk) in s_be.as_chunks::<64>().0.iter().enumerate() {
                    assert!(
                        chunk.iter().any(|&b| b != 0),
                        "node {nid} share 64-byte chunk #{chunk_idx} was all zero (upper bits leaked!)"
                    );
                }
            }

            for subset in [[0usize, 1, 2], [1, 3, 4], [0, 2, 4]] {
                let sub_shares: Vec<(u16, [u8; VOPRF_ELEMENT_LEN])> = subset
                    .iter()
                    .map(|&idx| (shares[idx].0, *shares[idx].1))
                    .collect();
                let recovered = reconstruct_scalar_lagrange_mod_q(&sub_shares);
                assert_eq!(&recovered, secret_be);

                let under_threshold = &sub_shares[..2];
                let wrong = reconstruct_scalar_lagrange_mod_q(under_threshold);
                assert_ne!(&wrong, secret_be);
            }

            let master_key = MonarchOracleNodeKey::from_raw_scalar_be(secret_be, 1).unwrap();
            let (blinded, blind_state) = voprf_client_blind(b"mon03@elektrine.com").unwrap();
            let z_master = master_key.evaluate(&blinded).unwrap();

            let partials: Vec<(u16, [u8; VOPRF_ELEMENT_LEN])> =
                [shares[0].clone(), shares[2].clone(), shares[4].clone()]
                    .iter()
                    .map(|(nid, sb)| {
                        let nk = MonarchOracleNodeKey::from_raw_scalar_be(sb, *nid).unwrap();
                        (*nid, nk.evaluate(&blinded).unwrap())
                    })
                    .collect();
            let z_combined = voprf_combine_threshold_evaluations(&partials).unwrap();
            assert_eq!(z_combined, z_master);
            let out_a =
                voprf_client_unblind_and_finalize(b"mon03@elektrine.com", &blind_state, &z_master)
                    .unwrap();
            let out_b = voprf_client_unblind_and_finalize(
                b"mon03@elektrine.com",
                &blind_state,
                &z_combined,
            )
            .unwrap();
            assert_eq!(*out_a, *out_b);
        }
    }

    #[test]
    fn additive_to_shamir_reshare_preserves_voprf_output() {
        let node1 = MonarchOracleNodeKey::from_secret_seed(b"prod-node-1-seed", 1);
        let node2 = MonarchOracleNodeKey::from_secret_seed(b"prod-node-2-seed", 2);

        let combine_additive = |a: &[u8; VOPRF_ELEMENT_LEN], b: &[u8; VOPRF_ELEMENT_LEN]| {
            let za = ModP::new(&U4096::from_be_slice(a));
            let zb = ModP::new(&U4096::from_be_slice(b));
            uint4096_to_be_512(&za.mul(&zb).retrieve())
        };

        let (blinded, blind_state) = voprf_client_blind(b"alice@elektrine.com").unwrap();
        let z1 = node1.evaluate(&blinded).unwrap();
        let z2 = node2.evaluate(&blinded).unwrap();
        let z_orig = combine_additive(&z1, &z2);
        let orig_hash =
            voprf_client_unblind_and_finalize(b"alice@elektrine.com", &blind_state, &z_orig)
                .unwrap();

        let master_k = combine_additive_scalars_mod_q(&[
            *node1.to_scalar_be_zeroizing(),
            *node2.to_scalar_be_zeroizing(),
        ])
        .unwrap();
        let shamir_shares = shamir_split_scalar_mod_q(&master_k, 2, &[1, 2, 3]).unwrap();

        for (a, b) in [(0usize, 1usize), (0, 2), (1, 2)] {
            let ka =
                MonarchOracleNodeKey::from_raw_scalar_be(&shamir_shares[a].1, shamir_shares[a].0)
                    .unwrap();
            let kb =
                MonarchOracleNodeKey::from_raw_scalar_be(&shamir_shares[b].1, shamir_shares[b].0)
                    .unwrap();
            let za = ka.evaluate(&blinded).unwrap();
            let zb = kb.evaluate(&blinded).unwrap();
            let z_comb =
                voprf_combine_threshold_evaluations(&[(ka.node_id(), za), (kb.node_id(), zb)])
                    .unwrap();
            let hash =
                voprf_client_unblind_and_finalize(b"alice@elektrine.com", &blind_state, &z_comb)
                    .unwrap();
            assert_eq!(*hash, *orig_hash);
        }

        let recovered_k = shamir_reconstruct_scalar_mod_q(&[
            (shamir_shares[0].0, *shamir_shares[0].1),
            (shamir_shares[2].0, *shamir_shares[2].1),
        ])
        .unwrap();
        assert_eq!(*recovered_k, *master_k);

        let fresh_additive = split_additive_scalars_mod_q(&recovered_k, &[1, 2]).unwrap();
        assert_ne!(*fresh_additive[0].1, *node1.to_scalar_be_zeroizing());
        assert_ne!(*fresh_additive[1].1, *node2.to_scalar_be_zeroizing());

        let n1 = MonarchOracleNodeKey::from_raw_scalar_be(&fresh_additive[0].1, 1).unwrap();
        let n2 = MonarchOracleNodeKey::from_raw_scalar_be(&fresh_additive[1].1, 2).unwrap();
        let z_fresh = combine_additive(
            &n1.evaluate(&blinded).unwrap(),
            &n2.evaluate(&blinded).unwrap(),
        );
        let fresh_hash =
            voprf_client_unblind_and_finalize(b"alice@elektrine.com", &blind_state, &z_fresh)
                .unwrap();
        assert_eq!(*fresh_hash, *orig_hash);
    }
}
