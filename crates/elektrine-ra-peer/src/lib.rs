//! Mutual AMD SEV-SNP hardware-attested peer authentication (`elektrine-ra-peer`).
//!
//! Provides a single shared verifier and handshake protocol for enclave-to-enclave
//! links across Elektrine (`mx <-> mx2` Split-MX, `elektrine-edge <-> monarch`,
//! and cooperative SEV-SNP Grid nodes):
//!
//! 1. Offline-verifiable AMD SEV-SNP attestation bundles (`report + VCEK + ASK + ARK`),
//!    verified against hardcoded AMD Milan / Genoa / Turin Root Key (ARK) SHA-256
//!    fingerprints, RSA-PSS/PKCS1-SHA384 X.509 chain signatures, VCEK hardware ID and
//!    TCB SPL extensions (with CVE-2024-56161 floors), and ECDSA P-384 SHA-384 report
//!    signatures.
//! 2. Boot-ephemeral Ed25519 identity bound into `REPORT_DATA` via `/dev/sev-guest`
//!    (`SNP_GET_EXT_REPORT` with fallback to `SNP_GET_REPORT` + one-time self-chain
//!    KDS fetch), cached in RAM so handshakes never hit AMD KDS on the hot path.
//! 3. Two-message mutual authenticated ephemeral X25519 key exchange deriving
//!    forward-secret ChaCha20-Poly1305 AEAD keys and HTTP request-signing MAC keys,
//!    with `off | auto | required` rollout modes for zero-downtime UKI upgrades.

pub mod handshake;
pub mod sev_snp;
pub mod x509;

pub use handshake::{
    LocalRaIdentity, RaAeadCipher, RaClientHello, RaHandshakeState, RaPeerMode, RaServerHello,
    RaSessionKeys, RaSessionStore, RaVerifyPolicy, VerifiedPeerIdentity, compute_ra_http_mac_hex,
    parse_allowed_measurements_env, parse_ra_mode_env, verify_ra_http_mac_hex,
};
pub use sev_snp::{
    ARK_FP_GENOA, ARK_FP_MILAN, ARK_FP_TURIN, AmdGeneration, SevSnpAttestationBundle,
    SevSnpReport, SevSnpTcb, VerifyOptions, expected_peer_report_data, parse_sev_snp_report,
    verify_sev_snp_bundle,
};
