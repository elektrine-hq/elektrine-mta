#![no_main]

use libfuzzer_sys::fuzz_target;

use elektrine_core::mail_format::{
    decode_sealed_mail_header, decode_stateless_burner_alias, normalize_canonical_email,
    validate_public_handle,
};

fuzz_target!(|data: &[u8]| {
    let _ = decode_sealed_mail_header(data);

    let text = String::from_utf8_lossy(data);
    let _ = normalize_canonical_email(&text);
    let _ = validate_public_handle(&text);

    if data.len() >= 64 {
        let mut key = [0u8; 64];
        key.copy_from_slice(&data[..64]);
        let email = String::from_utf8_lossy(&data[64..]);
        let _ = decode_stateless_burner_alias(&key, &email, None);
    }
});
