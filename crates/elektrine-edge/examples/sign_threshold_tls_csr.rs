use data_encoding::HEXLOWER_PERMISSIVE;
use elektrine_edge::threshold_tls::build_threshold_p256_csr_pem_pair;

fn main() {
    let key_id = std::env::var("MONARCH_P256_KEY_ID").unwrap_or_else(|_| "tls_p256".to_string());
    let domain = std::env::var("PLATFORM_DOMAIN").unwrap_or_else(|_| "elektrine.com".to_string());
    let group_pk_hex =
        std::env::var("EDGE_THRESHOLD_TLS_GROUP_PUBKEY_HEX").expect("EDGE_THRESHOLD_TLS_GROUP_PUBKEY_HEX required");
    let url_a = std::env::var("MONARCH_URL_A").expect("MONARCH_URL_A required");
    let key_a = std::env::var("MONARCH_ADMIN_KEY_A").expect("MONARCH_ADMIN_KEY_A required");
    let url_b = std::env::var("MONARCH_URL_B").expect("MONARCH_URL_B required");
    let key_b = std::env::var("MONARCH_ADMIN_KEY_B").expect("MONARCH_ADMIN_KEY_B required");

    let pk_vec = HEXLOWER_PERMISSIVE
        .decode(group_pk_hex.trim().as_bytes())
        .expect("invalid group pubkey hex");
    assert_eq!(pk_vec.len(), 65, "expected 65-byte uncompressed P-256 pubkey");
    let mut group_pk = [0u8; 65];
    group_pk.copy_from_slice(&pk_vec);

    match build_threshold_p256_csr_pem_pair(
        &key_id,
        &domain,
        group_pk,
        &url_a,
        &key_a,
        &url_b,
        &key_b,
    ) {
        Ok(pem) => print!("{pem}"),
        Err(err) => {
            eprintln!("ERROR: {err}");
            std::process::exit(1);
        }
    }
}
