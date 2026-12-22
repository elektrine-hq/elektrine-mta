use super::*;
use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
use mail_auth::dkim::generate::DkimKeyPair;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rustls_pki_types::PrivatePkcs8KeyDer;
use tokio_rustls::TlsAcceptor;

mod dkim;
mod monarch;
mod smtp;

pub(super) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

pub(super) fn generate_self_signed_ed25519_cert()
-> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let seed = [0x42u8; 32];
    let sk = EdSigningKey::from_bytes(&seed);
    let pk_bytes = sk.verifying_key().to_bytes();

    let alg_ed25519 = der_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]);

    let atv = der_tlv(
        0x30,
        &[
            &[0x06, 0x03, 0x55, 0x04, 0x03][..],
            &der_tlv(0x0C, b"localhost"),
        ]
        .concat(),
    );
    let rdn = der_tlv(0x31, &atv);
    let name = der_tlv(0x30, &rdn);

    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );

    let mut spki_bits = vec![0x00];
    spki_bits.extend_from_slice(&pk_bytes);
    let spki = der_tlv(
        0x30,
        &[alg_ed25519.clone(), der_tlv(0x03, &spki_bits)].concat(),
    );

    let san_seq = der_tlv(0x30, &der_tlv(0x82, b"localhost"));
    let san_ext = der_tlv(
        0x30,
        &[
            &[0x06, 0x03, 0x55, 0x1D, 0x11][..],
            &der_tlv(0x04, &san_seq),
        ]
        .concat(),
    );
    let exts = der_tlv(0xA3, &der_tlv(0x30, &san_ext));

    let tbs_body = [
        der_tlv(0xA0, &[0x02, 0x01, 0x02]),
        vec![0x02, 0x01, 0x01],
        alg_ed25519.clone(),
        name.clone(),
        validity,
        name,
        spki,
        exts,
    ]
    .concat();
    let tbs = der_tlv(0x30, &tbs_body);

    let sig = sk.sign(&tbs).to_bytes();
    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(&sig);

    let cert_der = der_tlv(
        0x30,
        &[tbs, alg_ed25519.clone(), der_tlv(0x03, &sig_bits)].concat(),
    );

    let inner_priv = der_tlv(0x04, &seed);
    let pkcs8 = der_tlv(
        0x30,
        &[
            vec![0x02, 0x01, 0x00],
            alg_ed25519,
            der_tlv(0x04, &inner_priv),
        ]
        .concat(),
    );

    (
        CertificateDer::from(cert_der),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
    )
}

pub(super) fn generate_test_rsa_pem() -> String {
    let pair = DkimKeyPair::generate_rsa(2048).expect("generate RSA 2048");
    let rsa_priv = RsaPrivateKey::from_pkcs1_der(pair.private_key()).expect("parse PKCS#1 DER");
    rsa_priv
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("encode PKCS#1 PEM")
        .to_string()
}

pub(super) async fn raw_http_call_unsigned(
    addr: SocketAddr,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.expect("connect HTTP");
    let payload = body.unwrap_or("");
    let auth_hdr = api_key
        .map(|k| format!("X-API-Key: {k}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         {auth_hdr}\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {payload}",
        payload.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    (code, resp_body.to_string())
}

pub(super) async fn raw_http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    static TEST_NONCE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut s = TcpStream::connect(addr).await.expect("connect HTTP");
    let payload = body.unwrap_or("");
    let auth_hdr = match api_key {
        Some(k) => {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
                .to_string();
            let seq = TEST_NONCE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let nonce = format!("test-nonce-{}-{seq}", std::process::id());
            let sig = ::monarch::http::compute_http_hmac_sha256_hex(
                k.as_bytes(),
                method,
                path,
                &ts,
                &nonce,
                payload.as_bytes(),
            );
            format!(
                "X-API-Key: {k}\r\n\
                 X-Elektrine-Timestamp: {ts}\r\n\
                 X-Elektrine-Nonce: {nonce}\r\n\
                 X-Elektrine-Signature: {sig}\r\n"
            )
        }
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         {auth_hdr}\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {payload}",
        payload.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    (code, resp_body.to_string())
}

pub(super) fn base_test_outbound_cfg(api_key: &str) -> PhoenixOutboundConfig {
    PhoenixOutboundConfig {
        mx_hostname: "mx.elektrine.com".into(),
        primary_domain: "elektrine.com".into(),
        api_key: Zeroizing::new(api_key.into()),
        dkim_dir: None,
        legacy_dkim_dirs: Vec::new(),
        default_dkim_selector: "default".into(),
        dns_servers: Vec::new(),
        dnssec_validate: false,
        bind_ipv4: None,
        bind_ipv6: None,
        smtp_port_override: None,
    }
}

pub(super) fn build_ca_or_leaf_ed25519_cert(
    subject_cn: &[u8],
    issuer_cn: &[u8],
    san_dns: Option<&[u8]>,
    is_ca: bool,
    subject_pk_bytes: &[u8; 32],
    signer_sk: &EdSigningKey,
    serial: u8,
) -> CertificateDer<'static> {
    let alg_ed25519 = der_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]);
    let make_name = |cn: &[u8]| {
        let atv = der_tlv(
            0x30,
            &[
                [0x06, 0x03, 0x55, 0x04, 0x03].as_slice(),
                &der_tlv(0x0C, cn),
            ]
            .concat(),
        );
        der_tlv(0x30, &der_tlv(0x31, &atv))
    };
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );
    let mut spki_bits = vec![0x00];
    spki_bits.extend_from_slice(subject_pk_bytes);
    let spki = der_tlv(
        0x30,
        &[alg_ed25519.clone(), der_tlv(0x03, &spki_bits)].concat(),
    );

    let mut ext_items = Vec::new();
    let bc_val = if is_ca {
        der_tlv(0x30, &[0x01, 0x01, 0xFF])
    } else {
        der_tlv(0x30, &[])
    };
    ext_items.extend_from_slice(&der_tlv(
        0x30,
        &[
            &[0x06, 0x03, 0x55, 0x1D, 0x13][..],
            &[0x01, 0x01, 0xFF][..],
            &der_tlv(0x04, &bc_val),
        ]
        .concat(),
    ));
    let ku_bits = if is_ca {
        der_tlv(0x03, &[0x02, 0x04])
    } else {
        der_tlv(0x03, &[0x07, 0x80])
    };
    ext_items.extend_from_slice(&der_tlv(
        0x30,
        &[
            &[0x06, 0x03, 0x55, 0x1D, 0x0F][..],
            &[0x01, 0x01, 0xFF][..],
            &der_tlv(0x04, &ku_bits),
        ]
        .concat(),
    ));
    if let Some(dns_name) = san_dns {
        let san_seq = der_tlv(0x30, &der_tlv(0x82, dns_name));
        ext_items.extend_from_slice(&der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1D, 0x11][..],
                &der_tlv(0x04, &san_seq),
            ]
            .concat(),
        ));
    }

    let exts = der_tlv(0xA3, &der_tlv(0x30, &ext_items));
    let tbs = der_tlv(
        0x30,
        &[
            der_tlv(0xA0, &[0x02, 0x01, 0x02]),
            vec![0x02, 0x01, serial],
            alg_ed25519.clone(),
            make_name(issuer_cn),
            validity,
            make_name(subject_cn),
            spki,
            exts,
        ]
        .concat(),
    );
    let sig = signer_sk.sign(&tbs).to_bytes();
    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(&sig);
    CertificateDer::from(der_tlv(
        0x30,
        &[tbs, alg_ed25519, der_tlv(0x03, &sig_bits)].concat(),
    ))
}
