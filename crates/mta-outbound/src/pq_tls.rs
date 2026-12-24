//! Pure-Rust hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`,
//! `NamedGroup` `0x11ec` per `draft-ietf-tls-ecdhe-mlkem`) for outbound SMTP
//! STARTTLS and MTA-STS/DANE connections.

use elektrine_core::mlkem768::{self, MlKem768Keypair};
use elektrine_core::{MLKEM768_CT_LEN, MLKEM768_EK_LEN, X25519_KEY_LEN};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Hybrid post-quantum key exchange `X25519MLKEM768` (`0x11ec`).
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

/// Returns `rustls::crypto::ring::default_provider()` with `X25519MLKEM768`
/// prioritized ahead of classical `X25519`, `SECP256R1`, and `SECP384R1`.
pub fn default_pq_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut kx_groups = Vec::with_capacity(provider.kx_groups.len() + 1);
    kx_groups.push(X25519MLKEM768);
    kx_groups.extend(provider.kx_groups);
    provider.kx_groups = kx_groups;
    provider
}

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = rustls::crypto::ring::kx_group::X25519.start()?;
        let pq_kp = MlKem768Keypair::generate()
            .map_err(|_| Error::General("ML-KEM-768 key generation failed".into()))?;

        let mut combined_pub_key = Vec::with_capacity(MLKEM768_EK_LEN + X25519_KEY_LEN);
        combined_pub_key.extend_from_slice(pq_kp.encapsulation_key());
        combined_pub_key.extend_from_slice(classical.pub_key());

        Ok(Box::new(ActiveX25519MlKem768 {
            classical,
            pq_kp,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_EK_LEN + X25519_KEY_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_ek, classical_share) = client_share.split_at(MLKEM768_EK_LEN);

        let cl = rustls::crypto::ring::kx_group::X25519.start_and_complete(classical_share)?;
        let (pq_ct, pq_ss) = mlkem768::encapsulate(pq_ek).map_err(|_| INVALID_KEY_SHARE)?;

        let mut pub_key = Vec::with_capacity(MLKEM768_CT_LEN + X25519_KEY_LEN);
        pub_key.extend_from_slice(&pq_ct);
        pub_key.extend_from_slice(&cl.pub_key);

        let mut combined_secret = Zeroizing::new([0u8; 64]);
        combined_secret[..32].copy_from_slice(&*pq_ss);
        combined_secret[32..].copy_from_slice(cl.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(&combined_secret[..]),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    pq_kp: MlKem768Keypair,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CT_LEN + X25519_KEY_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_ct, classical_share) = peer_pub_key.split_at(MLKEM768_CT_LEN);

        let cl_ss = self.classical.complete(classical_share)?;
        let pq_ss = self
            .pq_kp
            .decapsulate(pq_ct)
            .map_err(|_| INVALID_KEY_SHARE)?;

        let mut combined_secret = Zeroizing::new([0u8; 64]);
        combined_secret[..32].copy_from_slice(&*pq_ss);
        combined_secret[32..].copy_from_slice(cl_ss.secret_bytes());

        Ok(SharedSecret::from(&combined_secret[..]))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}
