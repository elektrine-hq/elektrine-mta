#![no_main]

use libfuzzer_sys::fuzz_target;

use elektrine_core::kt_vrf::{
    KT_VRF_PROOF_LEN, kt_vrf_key_commitment, r255_vrf_hash_to_point, r255_vrf_verify,
};

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 + KT_VRF_PROOF_LEN {
        return;
    }

    let mut pub_key = [0u8; 32];
    pub_key.copy_from_slice(&data[..32]);

    let mut proof = [0u8; KT_VRF_PROOF_LEN];
    proof.copy_from_slice(&data[32..32 + KT_VRF_PROOF_LEN]);

    let rest = &data[32 + KT_VRF_PROOF_LEN..];
    let address = String::from_utf8_lossy(rest);

    let _ = r255_vrf_hash_to_point(&address);
    let _ = r255_vrf_verify(&pub_key, &address, &proof);
    let _ = kt_vrf_key_commitment(&pub_key, rest.first().copied().unwrap_or(1), rest);
});
