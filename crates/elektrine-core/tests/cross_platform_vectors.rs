mod common;

use common::*;
use elektrine_core::{
    HEADER_BLOB_LEN, KeyEpoch, PrivacyPassChallenge, VoucherPurpose, compute_franking_stamp,
    seal_header_blob_hybrid, unseal_header_blob_hybrid, zeroize_with_fence,
};
use std::fs;
use std::path::PathBuf;

#[test]
fn endianness_and_wire_format_portability() {
    let epoch = KeyEpoch::new(0x42).unwrap();
    assert_eq!(epoch.as_u8(), 0x42);

    let epoch_id: u32 = 0x12345678;
    let challenge = PrivacyPassChallenge {
        epoch_id,
        purpose: VoucherPurpose::MaidVpnExit,
        token_nonce: [0xaa; 32],
    };
    let canonical = challenge.canonical_bytes();
    assert_eq!(&canonical[0..4], &[0x12, 0x34, 0x56, 0x78]);
    assert_eq!(canonical[4], VoucherPurpose::MaidVpnExit as u8);
    assert_eq!(&canonical[5..37], &[0xaa; 32]);

    let (pub_bundle, sec_bundle) = generate_test_hybrid_keypair(epoch);
    let payload = b"portable endian test";
    let blob = seal_header_blob_hybrid(&pub_bundle, payload, b"aad-endian")
        .expect("seal_header_blob_hybrid must succeed");
    assert_eq!(blob.as_bytes().len(), HEADER_BLOB_LEN);

    let unsealed = unseal_header_blob_hybrid(&sec_bundle, &blob, b"aad-endian")
        .expect("unseal_header_blob_hybrid must succeed");
    assert_eq!(&*unsealed, payload);
}

#[test]
fn memory_zeroization_and_compiler_fence_guarantees() {
    let mut secret_buf = [0x55u8; 64];
    assert_ne!(secret_buf, [0u8; 64]);

    zeroize_with_fence(&mut secret_buf);
    assert_eq!(
        secret_buf, [0u8; 64],
        "zeroize_with_fence must zeroize all sensitive bytes"
    );

    let mut dyn_secret = vec![0x77u8; 1024];
    zeroize_with_fence(&mut dyn_secret);
    assert!(dyn_secret.iter().all(|&b| b == 0));
}

#[test]
fn csprng_entropy_source_portability() {
    let mut entropy_1 = [0u8; 32];
    let mut entropy_2 = [0u8; 32];

    getrandom::fill(&mut entropy_1).expect("getrandom must succeed on active OS");
    getrandom::fill(&mut entropy_2).expect("getrandom must succeed on active OS");

    assert_ne!(entropy_1, [0u8; 32], "Entropy must not be all zeros");
    assert_ne!(entropy_2, [0u8; 32], "Entropy must not be all zeros");
    assert_ne!(
        entropy_1, entropy_2,
        "Consecutive entropy samples must be distinct"
    );
}

#[test]
fn conditional_compilation_audit_for_linux_and_macos() {
    let mta_inbound_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mta-inbound");
    if !mta_inbound_dir.exists() {
        // Standalone vendored builds (such as elektrine-suite) do not ship the
        // sibling elektrine-mta crates; the audit runs in elektrine-mta CI.
        return;
    }
    let secret_ram_path = mta_inbound_dir.join("src/secret_ram.rs");
    assert!(
        secret_ram_path.exists(),
        "missing expected sibling file: {}",
        secret_ram_path.display()
    );
    let secret_ram_src = fs::read_to_string(&secret_ram_path).expect("read secret_ram.rs");
    assert!(
        secret_ram_src.contains("#[cfg(target_os = \"linux\")]"),
        "secret_ram.rs must conditionally guard Linux-specific syscalls"
    );
    assert!(
        secret_ram_src.contains("SYS_MEMFD_SECRET") || secret_ram_src.contains("447"),
        "secret_ram.rs must reference SYS_MEMFD_SECRET 447 under Linux cfg"
    );
    assert!(
        secret_ram_src.contains("MAP_ANONYMOUS") && secret_ram_src.contains("mlock"),
        "secret_ram.rs must implement portable mmap + mlock fallback for non-Linux / macOS"
    );
}

#[test]
fn runtime_target_execution_sanity() {
    let epoch = KeyEpoch::INITIAL;
    let (pub_bundle, sec_bundle) = generate_test_hybrid_keypair(epoch);

    let payload = b"Cross-platform hybrid crypto execution test";
    let blob = seal_header_blob_hybrid(&pub_bundle, payload, b"aad-test")
        .expect("Hybrid KEM seal must succeed on host architecture");
    let unsealed = unseal_header_blob_hybrid(&sec_bundle, &blob, b"aad-test")
        .expect("Hybrid KEM unseal must succeed on host architecture");
    assert_eq!(&*unsealed, payload);

    let franking_key = [0x99u8; 32];
    let origin_hash = [0x42u8; 32];
    let stamp = compute_franking_stamp(&franking_key, &origin_hash, payload);
    assert!(elektrine_core::verify_franking_stamp(
        &franking_key,
        &origin_hash,
        payload,
        &stamp
    ));
}
