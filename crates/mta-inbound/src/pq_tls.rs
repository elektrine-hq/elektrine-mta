//! Pure-Rust hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`,
//! `NamedGroup` `0x11ec` per `draft-ietf-tls-ecdhe-mlkem`).
//!
//! Combines `elektrine-core`'s FIPS 203 `ML-KEM-768` (`ml-kem`) with `ring`'s
//! `X25519` inside a `rustls::crypto::CryptoProvider` so SMTP STARTTLS (`:25`,
//! `:465`, `:587`) negotiates hybrid post-quantum key exchange with zero C/CMake
//! dependencies while retaining 1-RTT classical X25519 fallback.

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
///
/// Per `draft-ietf-tls-ecdhe-mlkem`, the ML-KEM-768 component precedes X25519 in
/// client key shares (`1184 || 32 = 1216`), server key shares (`1088 || 32 = 1120`),
/// and concatenated shared secrets (`32 || 32 = 64`).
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{
        ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection,
        SignatureScheme,
    };
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

    use super::*;
    use crate::enclave_tls::load_or_generate_enclave_tls;

    #[derive(Debug)]
    struct AcceptAnyCertForTest(Arc<CryptoProvider>);

    impl ServerCertVerifier for AcceptAnyCertForTest {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    fn drive_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        let mut buf = Vec::new();
        for _ in 0..16 {
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut slice = &buf[..];
                server.read_tls(&mut slice).unwrap();
                server.process_new_packets().unwrap();
            }
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut slice = &buf[..];
                client.read_tls(&mut slice).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
    }

    #[test]
    fn x25519mlkem768_wire_lengths_and_roundtrip() {
        let active = X25519MLKEM768.start().unwrap();
        assert_eq!(active.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(active.pub_key().len(), 1216);
        assert_eq!(active.hybrid_component().unwrap().0, NamedGroup::X25519);
        assert_eq!(active.hybrid_component().unwrap().1.len(), 32);

        let completed = X25519MLKEM768.start_and_complete(active.pub_key()).unwrap();
        assert_eq!(completed.group, NamedGroup::X25519MLKEM768);
        assert_eq!(completed.pub_key.len(), 1120);
        assert_eq!(completed.secret.secret_bytes().len(), 64);

        let client_ss = active.complete(&completed.pub_key).unwrap();
        assert_eq!(client_ss.secret_bytes(), completed.secret.secret_bytes());

        assert!(X25519MLKEM768.start_and_complete(&[0u8; 32]).is_err());
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
    }

    #[test]
    fn tls13_negotiates_x25519mlkem768_and_falls_back_to_x25519() {
        let mat = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let pq_provider = Arc::new(default_pq_provider());
        let classical_provider = Arc::new(rustls::crypto::ring::default_provider());

        let pq_server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&pq_provider))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(mat.certs.clone(), mat.priv_key.clone_key())
                .unwrap(),
        );

        let pq_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&pq_provider))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCertForTest(Arc::clone(
                    &pq_provider,
                ))))
                .with_no_client_auth(),
        );

        let classical_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&classical_provider))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCertForTest(Arc::clone(
                    &classical_provider,
                ))))
                .with_no_client_auth(),
        );

        let classical_server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&classical_provider))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(mat.certs, mat.priv_key)
                .unwrap(),
        );

        // 1. PQ client <-> PQ server negotiates X25519MLKEM768
        let mut c1 = ClientConnection::new(
            Arc::clone(&pq_client_cfg),
            ServerName::try_from("mx.elektrine.com").unwrap(),
        )
        .unwrap();
        let mut s1 = ServerConnection::new(Arc::clone(&pq_server_cfg)).unwrap();
        drive_handshake(&mut c1, &mut s1);
        assert_eq!(
            c1.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            s1.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );

        // 2. Classical client <-> PQ server negotiates X25519 cleanly
        let mut c2 = ClientConnection::new(
            classical_client_cfg,
            ServerName::try_from("mx.elektrine.com").unwrap(),
        )
        .unwrap();
        let mut s2 = ServerConnection::new(pq_server_cfg).unwrap();
        drive_handshake(&mut c2, &mut s2);
        assert_eq!(
            s2.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519
        );

        // 3. PQ client <-> classical server uses hybrid_component fallback to X25519
        let mut c3 = ClientConnection::new(
            pq_client_cfg,
            ServerName::try_from("mx.elektrine.com").unwrap(),
        )
        .unwrap();
        let mut s3 = ServerConnection::new(classical_server_cfg).unwrap();
        drive_handshake(&mut c3, &mut s3);
        assert_eq!(
            c3.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519
        );
    }
}
