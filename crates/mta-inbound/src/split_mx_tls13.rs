//! RFC 8446 TLS 1.3 Server (`TLS_AES_128_GCM_SHA256` + `X25519`) backed by
//! interactive 2PC Split-MX (`mx-1` <-> `mx-2`).
//!
//! Peeks `ClientHello` on port 25 after `STARTTLS`. If the sender offers TLS 1.3
//! with `TLS_AES_128_GCM_SHA256` (`0x1301`) and `X25519` (`0x001d`), terminates
//! the TLS 1.3 connection jointly with `mx-2` so neither MX ever holds
//! `client_application_traffic_key` or email `DATA` plaintext. If a legacy
//! sender only offers TLS 1.2 or another cipher suite, returns `Fallback` with
//! the exact peeked bytes so `rustls` handles it seamlessly.

use std::sync::Arc;

use data_encoding::BASE64;
use elektrine_core::{
    MAX_SEALED_TLS13_RECORDS, SealedTls13Record, build_tls13_hkdf_expand_payload,
    build_tls13_server_cert_verify_preimage, hmac_sha256_slices,
};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rustls::SignatureScheme;
use rustls::sign::CertifiedKey;
use rustls_pki_types::CertificateDer;
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use elektrine_core::zeroize_with_fence;
use crate::split_mx::{SplitMxPeerClient, SplitMxThresholdCertBundle};

#[derive(Clone)]
pub enum SplitMxServerIdentity {
    /// 2-of-2 threshold signing (`ECDSA_NISTP256_SHA256` or `ED25519`) jointly with `mx-2`.
    /// Neither `mx-1` nor `mx-2` holds the full TLS certificate private key.
    Threshold(Arc<SplitMxThresholdCertBundle>),
    /// Local enclave `CertifiedKey` fallback when threshold TLS shares are not configured.
    Local(Arc<CertifiedKey>),
}

const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_CONTENT_ALERT: u8 = 0x15;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;

const TLS_CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_GROUP_X25519: u16 = 0x001d;
const TLS_VERSION_1_3: u16 = 0x0304;
const MAX_TLS_RECORD_BYTES: usize = 16384 + 256;

pub const SPLIT_MX_DATA_SIZE_EXCEEDED_ERR: &str = "blind DATA payload exceeds maximum message size";

pub struct SealedRecordsDataOutput {
    pub start_seq: u64,
    pub client_app_iv: [u8; 12],
    pub records: Vec<SealedTls13Record>,
}

pub enum SplitTlsAcceptOutcome<S> {
    Accepted(SplitMxTls13Session<S>),
    /// Sender did not offer TLS 1.3 + AES_128_GCM_SHA256 + X25519; replay these
    /// exact bytes into the standard `rustls::TlsAcceptor`.
    Fallback {
        stream: S,
        peeked: Vec<u8>,
    },
}

pub struct LocalTls13Bridge {
    stream: tokio::io::DuplexStream,
    read_task: tokio::task::JoinHandle<()>,
    write_task: tokio::task::JoinHandle<()>,
}

pub struct LocalTls13Shutdown {
    read_task: tokio::task::JoinHandle<()>,
    write_task: tokio::task::JoinHandle<()>,
}

impl LocalTls13Bridge {
    pub fn split(
        self,
    ) -> (
        tokio::io::ReadHalf<tokio::io::DuplexStream>,
        tokio::io::WriteHalf<tokio::io::DuplexStream>,
        LocalTls13Shutdown,
    ) {
        let (r, w) = tokio::io::split(self.stream);
        (
            r,
            w,
            LocalTls13Shutdown {
                read_task: self.read_task,
                write_task: self.write_task,
            },
        )
    }
}

impl LocalTls13Shutdown {
    /// Drops the write half and waits for the TLS encrypt pump to flush all queued
    /// SMTP replies and `close_notify` onto the underlying TCP stream.
    pub async fn finish(
        self,
        mut writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    ) {
        let _ = writer.shutdown().await;
        drop(writer);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), self.write_task).await;
        self.read_task.abort();
    }
}

pub struct SplitMxTls13Session<S> {
    stream: S,
    peer: SplitMxPeerClient,
    server_app_key: LessSafeKey,
    server_app_iv: [u8; 12],
    server_app_seq: u64,
    client_app_iv: [u8; 12],
    client_app_seq: u64,
}

struct ParsedClientHello {
    raw_handshake_msg: Vec<u8>,
    legacy_session_id: Vec<u8>,
    client_x25519_u: Option<[u8; 32]>,
    sig_schemes: Vec<SignatureScheme>,
}

fn hkdf_expand_label_local(secret: &[u8; 32], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let payload = build_tls13_hkdf_expand_payload(label, context, len as u16);
    let digest = hmac_sha256_slices(secret, &[&payload]);
    digest[..len].to_vec()
}

fn derive_traffic_key_iv(secret: &[u8; 32]) -> Result<(LessSafeKey, [u8; 12]), String> {
    let key_bytes = hkdf_expand_label_local(secret, b"key", b"", 16);
    let iv_bytes = hkdf_expand_label_local(secret, b"iv", b"", 12);
    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes)
        .map_err(|_| "invalid AES-128-GCM traffic key".to_string())?;
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_bytes);
    Ok((LessSafeKey::new(unbound), iv))
}

fn compute_record_nonce(base_iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *base_iv;
    let seq_be = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_be[i];
    }
    nonce
}

fn parse_client_hello(handshake_msg: &[u8]) -> Option<ParsedClientHello> {
    if handshake_msg.len() < 4 || handshake_msg[0] != 0x01 {
        return None;
    }
    let body_len = ((handshake_msg[1] as usize) << 16)
        | ((handshake_msg[2] as usize) << 8)
        | (handshake_msg[3] as usize);
    if handshake_msg.len() != 4 + body_len || body_len < 38 {
        return None;
    }
    let body = &handshake_msg[4..];
    let mut pos = 2 + 32; // legacy_version + random
    if pos >= body.len() {
        return None;
    }
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 2 > body.len() {
        return None;
    }
    let legacy_session_id = body[pos..pos + sid_len].to_vec();
    pos += sid_len;

    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cs_len % 2 != 0 || pos + cs_len + 1 > body.len() {
        return None;
    }
    let mut has_aes128_gcm = false;
    for chunk in body[pos..pos + cs_len].chunks_exact(2) {
        if u16::from_be_bytes([chunk[0], chunk[1]]) == TLS_CIPHER_AES_128_GCM_SHA256 {
            has_aes128_gcm = true;
            break;
        }
    }
    if !has_aes128_gcm {
        return None;
    }
    pos += cs_len;

    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + ext_len > body.len() {
        return None;
    }
    let exts = &body[pos..pos + ext_len];

    let mut has_tls13 = false;
    let mut offers_x25519_group = false;
    let mut client_x25519_u: Option<[u8; 32]> = None;
    let mut sig_schemes = Vec::new();
    let mut ep = 0usize;
    while ep + 4 <= exts.len() {
        let ext_type = u16::from_be_bytes([exts[ep], exts[ep + 1]]);
        let elen = u16::from_be_bytes([exts[ep + 2], exts[ep + 3]]) as usize;
        ep += 4;
        if ep + elen > exts.len() {
            return None;
        }
        let edata = &exts[ep..ep + elen];
        ep += elen;

        match ext_type {
            // supported_groups (0x000a)
            0x000a if edata.len() >= 2 => {
                let glen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                if 2 + glen <= edata.len() && glen % 2 == 0 {
                    for chunk in edata[2..2 + glen].chunks_exact(2) {
                        if u16::from_be_bytes([chunk[0], chunk[1]]) == TLS_GROUP_X25519 {
                            offers_x25519_group = true;
                        }
                    }
                }
            }
            // supported_versions (0x002b)
            0x002b if !edata.is_empty() => {
                let vlen = edata[0] as usize;
                if 1 + vlen <= edata.len() && vlen % 2 == 0 {
                    for chunk in edata[1..1 + vlen].chunks_exact(2) {
                        if u16::from_be_bytes([chunk[0], chunk[1]]) == TLS_VERSION_1_3 {
                            has_tls13 = true;
                        }
                    }
                }
            }
            // key_share (0x0033)
            0x0033 if edata.len() >= 2 => {
                let klen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                let mut kp = 2usize;
                let kend = (2 + klen).min(edata.len());
                while kp + 4 <= kend {
                    let group = u16::from_be_bytes([edata[kp], edata[kp + 1]]);
                    let key_len = u16::from_be_bytes([edata[kp + 2], edata[kp + 3]]) as usize;
                    kp += 4;
                    if kp + key_len > kend {
                        break;
                    }
                    if group == TLS_GROUP_X25519 && key_len == 32 {
                        let mut u = [0u8; 32];
                        u.copy_from_slice(&edata[kp..kp + 32]);
                        client_x25519_u = Some(u);
                    }
                    kp += key_len;
                }
            }
            // signature_algorithms (0x000d)
            0x000d if edata.len() >= 2 => {
                let slen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                if 2 + slen <= edata.len() && slen % 2 == 0 {
                    for chunk in edata[2..2 + slen].chunks_exact(2) {
                        sig_schemes.push(SignatureScheme::from(u16::from_be_bytes([
                            chunk[0], chunk[1],
                        ])));
                    }
                }
            }
            _ => {}
        }
    }

    if !has_tls13 || (client_x25519_u.is_none() && !offers_x25519_group) {
        return None;
    }
    Some(ParsedClientHello {
        raw_handshake_msg: handshake_msg.to_vec(),
        legacy_session_id,
        client_x25519_u,
        sig_schemes,
    })
}

fn wrap_handshake_msg(hs_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(hs_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn wrap_tls_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.push(0x03);
    out.push(0x03);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn encrypt_tls13_record(
    key: &LessSafeKey,
    base_iv: &[u8; 12],
    seq: &mut u64,
    inner_type: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let nonce_bytes = compute_record_nonce(base_iv, *seq);
    *seq = seq
        .checked_add(1)
        .ok_or_else(|| "TLS 1.3 sequence overflow".to_string())?;

    let mut in_out = Vec::with_capacity(plaintext.len() + 1 + 16);
    in_out.extend_from_slice(plaintext);
    in_out.push(inner_type);
    let ct_len = (in_out.len() + 16) as u16;
    let aad_bytes = [
        TLS_CONTENT_APPLICATION_DATA,
        0x03,
        0x03,
        (ct_len >> 8) as u8,
        (ct_len & 0xff) as u8,
    ];
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(&aad_bytes),
        &mut in_out,
    )
    .map_err(|_| "TLS 1.3 record seal failed".to_string())?;
    Ok(wrap_tls_record(TLS_CONTENT_APPLICATION_DATA, &in_out))
}

fn decrypt_tls13_record_local(
    key: &LessSafeKey,
    base_iv: &[u8; 12],
    seq: &mut u64,
    aad: &[u8; 5],
    ciphertext_and_tag: &[u8],
) -> Result<(u8, Vec<u8>), String> {
    let nonce_bytes = compute_record_nonce(base_iv, *seq);
    *seq = seq
        .checked_add(1)
        .ok_or_else(|| "TLS 1.3 sequence overflow".to_string())?;
    let mut buf = ciphertext_and_tag.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| "TLS 1.3 handshake record decrypt failed".to_string())?;
    // Strip trailing zero padding and read inner content type per RFC 8446 Section 5.4
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err("empty TLS 1.3 inner plaintext".to_string());
    }
    let inner_type = plain[end - 1];
    Ok((inner_type, plain[..end - 1].to_vec()))
}

async fn read_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u8, [u8; 5], Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("TLS record header read failed: {e}"))?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_TLS_RECORD_BYTES {
        return Err("TLS record exceeds RFC 8446 limit".to_string());
    }
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| format!("TLS record body read failed: {e}"))?;
    Ok((hdr[0], hdr, body))
}

/// RFC 8446 Section 4.1.3 special SHA-256("HelloRetryRequest") random value.
const TLS13_HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn build_hello_retry_request(session_id: &[u8]) -> Vec<u8> {
    let mut exts = Vec::with_capacity(4 + 2 + 4 + 2);
    // supported_versions: 0x0304
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());
    // key_share (selected_group = X25519 0x001d)
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&TLS_GROUP_X25519.to_be_bytes());

    let mut body = Vec::with_capacity(2 + 32 + 1 + session_id.len() + 2 + 1 + 2 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&TLS13_HRR_RANDOM);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&TLS_CIPHER_AES_128_GCM_SHA256.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake_msg(0x02, &body)
}

fn build_server_hello(session_id: &[u8], server_x25519_u: &[u8; 32]) -> Result<Vec<u8>, String> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|e| e.to_string())?;

    let mut exts = Vec::with_capacity(4 + 2 + 4 + 36);
    // supported_versions: 0x0304
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());
    // key_share: X25519 (0x001d) + 32-byte Montgomery u
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&TLS_GROUP_X25519.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(server_x25519_u);

    let mut body = Vec::with_capacity(2 + 32 + 1 + session_id.len() + 2 + 1 + 2 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&TLS_CIPHER_AES_128_GCM_SHA256.to_be_bytes());
    body.push(0x00); // legacy_compression_method
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    Ok(wrap_handshake_msg(0x02, &body))
}

fn build_certificate_msg(certs: &[CertificateDer<'static>]) -> Vec<u8> {
    let mut list = Vec::new();
    for cert in certs {
        let bytes = cert.as_ref();
        let len = bytes.len();
        list.push(((len >> 16) & 0xff) as u8);
        list.push(((len >> 8) & 0xff) as u8);
        list.push((len & 0xff) as u8);
        list.extend_from_slice(bytes);
        list.extend_from_slice(&0u16.to_be_bytes()); // empty cert extensions
    }
    let mut body = Vec::with_capacity(1 + 3 + list.len());
    body.push(0x00); // empty certificate_request_context
    let llen = list.len();
    body.push(((llen >> 16) & 0xff) as u8);
    body.push(((llen >> 8) & 0xff) as u8);
    body.push((llen & 0xff) as u8);
    body.extend_from_slice(&list);
    wrap_handshake_msg(0x0b, &body)
}

fn wrap_certificate_verify_msg(scheme: SignatureScheme, sig: &[u8]) -> Vec<u8> {
    let scheme_u16 = u16::from(scheme);
    let mut body = Vec::with_capacity(4 + sig.len());
    body.extend_from_slice(&scheme_u16.to_be_bytes());
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(sig);
    wrap_handshake_msg(0x0f, &body)
}

fn build_certificate_verify_msg_local(
    cert_key: &CertifiedKey,
    offered_schemes: &[SignatureScheme],
    transcript_hash: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let signer = cert_key
        .key
        .choose_scheme(offered_schemes)
        .ok_or_else(|| "no mutually supported TLS 1.3 signature scheme".to_string())?;
    let preimage = build_tls13_server_cert_verify_preimage(transcript_hash)
        .map_err(|e| format!("CertVerify preimage error: {e}"))?;
    let sig = signer
        .sign(&preimage)
        .map_err(|e| format!("CertVerify signing failed: {e}"))?;
    Ok(wrap_certificate_verify_msg(signer.scheme(), &sig))
}

/// Attempts to accept a TLS 1.3 connection via interactive 2PC Split-MX with `mx-2`.
/// Falls back cleanly with peeked bytes if the client doesn't offer TLS 1.3 + AES-128-GCM + X25519.
pub async fn accept_split_mx_tls13<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    server_identity: SplitMxServerIdentity,
    peer_addr: &str,
    hmac_key: &[u8],
) -> Result<SplitTlsAcceptOutcome<S>, String> {
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("ClientHello header read failed: {e}"))?;
    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if hdr[0] != TLS_CONTENT_HANDSHAKE || rec_len == 0 || rec_len > MAX_TLS_RECORD_BYTES {
        let mut peeked = hdr.to_vec();
        if rec_len <= MAX_TLS_RECORD_BYTES {
            let mut rest = vec![0u8; rec_len];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| format!("ClientHello body read failed: {e}"))?;
            peeked.extend_from_slice(&rest);
        }
        return Ok(SplitTlsAcceptOutcome::Fallback { stream, peeked });
    }

    let mut rec_body = vec![0u8; rec_len];
    stream
        .read_exact(&mut rec_body)
        .await
        .map_err(|e| format!("ClientHello body read failed: {e}"))?;

    let Some(ch) = parse_client_hello(&rec_body) else {
        let mut peeked = Vec::with_capacity(5 + rec_body.len());
        peeked.extend_from_slice(&hdr);
        peeked.extend_from_slice(&rec_body);
        return Ok(SplitTlsAcceptOutcome::Fallback { stream, peeked });
    };
    if let SplitMxServerIdentity::Threshold(ref bundle) = server_identity
        && !ch.sig_schemes.contains(&bundle.identity.scheme())
    {
        let mut peeked = Vec::with_capacity(5 + rec_body.len());
        peeked.extend_from_slice(&hdr);
        peeked.extend_from_slice(&rec_body);
        return Ok(SplitTlsAcceptOutcome::Fallback { stream, peeked });
    }

    // Connect to mx-2 before writing any TLS flight back to the sender so an
    // unreachable secondary can fall back cleanly to single-enclave TLS with the
    // exact untouched ClientHello bytes.
    let mut peer = match SplitMxPeerClient::connect(peer_addr, hmac_key).await {
        Ok(peer) => peer,
        Err(_) => {
            let mut peeked = Vec::with_capacity(5 + rec_body.len());
            peeked.extend_from_slice(&hdr);
            peeked.extend_from_slice(&rec_body);
            return Ok(SplitTlsAcceptOutcome::Fallback { stream, peeked });
        }
    };

    // Handle RFC 8446 HelloRetryRequest if client offered X25519 in supported_groups
    // but sent another key_share (e.g., X25519MLKEM768 from OpenSSL 3.5+ / modern MTAs).
    let mut transcript = Sha256::new();
    let mut transcript_before_sh = Vec::new();
    let sent_hrr = ch.client_x25519_u.is_none();
    let (ch, client_x25519_u) = if let Some(u) = ch.client_x25519_u {
        transcript.update(&ch.raw_handshake_msg);
        transcript_before_sh.extend_from_slice(&ch.raw_handshake_msg);
        (ch, u)
    } else {
        let ch1_hash: [u8; 32] = Sha256::digest(&ch.raw_handshake_msg).into();
        let hrr_msg = build_hello_retry_request(&ch.legacy_session_id);
        let mut hrr_flight = wrap_tls_record(TLS_CONTENT_HANDSHAKE, &hrr_msg);
        hrr_flight.extend_from_slice(&[
            TLS_CONTENT_CHANGE_CIPHER_SPEC,
            0x03,
            0x03,
            0x00,
            0x01,
            0x01,
        ]);
        stream
            .write_all(&hrr_flight)
            .await
            .map_err(|e| format!("HelloRetryRequest write failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("HelloRetryRequest flush failed: {e}"))?;

        let ch2_raw = loop {
            let (ctype, _aad, body) = read_tls_record(&mut stream).await?;
            if ctype == TLS_CONTENT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if ctype != TLS_CONTENT_HANDSHAKE {
                return Err(format!(
                    "expected ClientHello2 after HRR, got 0x{ctype:02x}"
                ));
            }
            break body;
        };
        let ch2 = parse_client_hello(&ch2_raw)
            .ok_or_else(|| "invalid ClientHello2 after HelloRetryRequest".to_string())?;
        let u2 = ch2
            .client_x25519_u
            .ok_or_else(|| "ClientHello2 missing requested X25519 key_share".to_string())?;
        // RFC 8446 Section 4.4.1 synthetic message_hash
        let msg_hash = wrap_handshake_msg(0xfe, &ch1_hash);
        transcript.update(&msg_hash);
        transcript.update(&hrr_msg);
        transcript.update(&ch2.raw_handshake_msg);
        transcript_before_sh.extend_from_slice(&msg_hash);
        transcript_before_sh.extend_from_slice(&hrr_msg);
        transcript_before_sh.extend_from_slice(&ch2.raw_handshake_msg);
        (ch2, u2)
    };

    let server_x25519_u = peer.init_handshake(&client_x25519_u).await?;

    let sh_msg = build_server_hello(&ch.legacy_session_id, &server_x25519_u)?;
    transcript.update(&sh_msg);
    let th_sh: [u8; 32] = transcript.clone().finalize().into();

    // Send ServerHello (+ dummy ChangeCipherSpec only if HRR didn't already send one per RFC 8446 D.4)
    let mut flight1 = wrap_tls_record(TLS_CONTENT_HANDSHAKE, &sh_msg);
    if !sent_hrr {
        flight1.extend_from_slice(&[TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    }
    stream
        .write_all(&flight1)
        .await
        .map_err(|e| format!("ServerHello write failed: {e}"))?;

    // Interactive 2PC X25519 + A2B + HKDF for handshake traffic secrets
    let hs_secrets = peer.derive_handshake_secrets(&th_sh).await?;
    let (srv_hs_key, srv_hs_iv) = derive_traffic_key_iv(&hs_secrets.server_hs_secret)?;
    let (cli_hs_key, cli_hs_iv) = derive_traffic_key_iv(&hs_secrets.client_hs_secret)?;
    let mut srv_hs_seq = 0u64;
    let mut cli_hs_seq = 0u64;

    // Build EncryptedExtensions + Certificate + CertificateVerify + server Finished
    let ee_msg = wrap_handshake_msg(0x08, &[0x00, 0x00]);
    let cert_msg = match &server_identity {
        SplitMxServerIdentity::Threshold(bundle) => build_certificate_msg(&bundle.certs),
        SplitMxServerIdentity::Local(cert_key) => build_certificate_msg(&cert_key.cert),
    };
    transcript.update(&ee_msg);
    transcript.update(&cert_msg);
    let th_cert: [u8; 32] = transcript.clone().finalize().into();

    let cv_msg = match &server_identity {
        SplitMxServerIdentity::Threshold(bundle) => {
            let (scheme, sig) = peer
                .sign_cert_verify(
                    &bundle.identity,
                    &transcript_before_sh,
                    &sh_msg,
                    &ee_msg,
                    &cert_msg,
                    &th_cert,
                )
                .await?;
            wrap_certificate_verify_msg(scheme, &sig)
        }
        SplitMxServerIdentity::Local(cert_key) => {
            build_certificate_verify_msg_local(cert_key, &ch.sig_schemes, &th_cert)?
        }
    };
    transcript.update(&cv_msg);
    let th_cv: [u8; 32] = transcript.clone().finalize().into();

    let srv_fin_key = hkdf_expand_label_local(&hs_secrets.server_hs_secret, b"finished", b"", 32);
    let srv_verify_data = hmac_sha256_slices(&srv_fin_key, &[&th_cv]);
    let srv_fin_msg = wrap_handshake_msg(0x14, &srv_verify_data);
    transcript.update(&srv_fin_msg);
    let th_sf: [u8; 32] = transcript.finalize().into();

    let mut flight2_plain =
        Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + srv_fin_msg.len());
    flight2_plain.extend_from_slice(&ee_msg);
    flight2_plain.extend_from_slice(&cert_msg);
    flight2_plain.extend_from_slice(&cv_msg);
    flight2_plain.extend_from_slice(&srv_fin_msg);

    // Split into <= 16KB TLS 1.3 handshake records if cert chain is large
    for chunk in flight2_plain.chunks(16384) {
        let rec = encrypt_tls13_record(
            &srv_hs_key,
            &srv_hs_iv,
            &mut srv_hs_seq,
            TLS_CONTENT_HANDSHAKE,
            chunk,
        )?;
        stream
            .write_all(&rec)
            .await
            .map_err(|e| format!("server handshake flight write failed: {e}"))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| format!("server handshake flush failed: {e}"))?;

    // Derive server_app_secret (opened) + client_app_key (STRICTLY SECRET-SHARED in 2PC!)
    let app_secrets = peer.derive_app_secrets(&th_sf).await?;
    let (server_app_key, server_app_iv) = derive_traffic_key_iv(&app_secrets.server_app_secret)?;

    // Read & verify Client Finished (skipping optional middlebox ChangeCipherSpec)
    let cli_fin_key = hkdf_expand_label_local(&hs_secrets.client_hs_secret, b"finished", b"", 32);
    let expected_cli_fin = hmac_sha256_slices(&cli_fin_key, &[&th_sf]);
    loop {
        let (ctype, aad, body) = read_tls_record(&mut stream).await?;
        if ctype == TLS_CONTENT_CHANGE_CIPHER_SPEC {
            continue;
        }
        if ctype == TLS_CONTENT_ALERT {
            return Err(format!("TLS client sent alert: {body:?}"));
        }
        if ctype != TLS_CONTENT_APPLICATION_DATA {
            return Err(format!(
                "unexpected TLS record type 0x{ctype:02x} awaiting Finished"
            ));
        }
        let (inner_type, plain) =
            decrypt_tls13_record_local(&cli_hs_key, &cli_hs_iv, &mut cli_hs_seq, &aad, &body)?;
        if inner_type != TLS_CONTENT_HANDSHAKE {
            return Err("expected handshake Finished record".to_string());
        }
        if plain.len() != 4 + 32 || plain[0] != 0x14 || plain[1..4] != [0, 0, 32] {
            return Err("malformed client Finished message".to_string());
        }
        if !bool::from(plain[4..36].ct_eq(&expected_cli_fin)) {
            return Err("client Finished MAC verification failed".to_string());
        }
        break;
    }

    Ok(SplitTlsAcceptOutcome::Accepted(SplitMxTls13Session {
        stream,
        peer,
        server_app_key,
        server_app_iv,
        server_app_seq: 0,
        client_app_iv: app_secrets.client_app_iv,
        client_app_seq: 0,
    }))
}

impl<S: AsyncRead + AsyncWrite + Unpin> SplitMxTls13Session<S> {
    pub async fn write_server_app(&mut self, plaintext: &[u8]) -> Result<(), String> {
        for chunk in plaintext.chunks(16384) {
            let rec = encrypt_tls13_record(
                &self.server_app_key,
                &self.server_app_iv,
                &mut self.server_app_seq,
                TLS_CONTENT_APPLICATION_DATA,
                chunk,
            )?;
            self.stream
                .write_all(&rec)
                .await
                .map_err(|e| format!("TLS 1.3 app write failed: {e}"))?;
        }
        self.stream
            .flush()
            .await
            .map_err(|e| format!("TLS 1.3 app flush failed: {e}"))?;
        Ok(())
    }

    /// Reads one small SMTP envelope record (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`)
    /// using interactive 2PC AES-128-GCM. Returns `Ok(None)` on clean close_notify/EOF.
    pub async fn read_envelope_app(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            let (ctype, aad, body) = match read_tls_record(&mut self.stream).await {
                Ok(r) => r,
                Err(_) => return Ok(None),
            };
            if ctype == TLS_CONTENT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if ctype != TLS_CONTENT_APPLICATION_DATA || body.len() < 17 {
                return Ok(None);
            }
            let nonce = compute_record_nonce(&self.client_app_iv, self.client_app_seq);
            self.client_app_seq = self
                .client_app_seq
                .checked_add(1)
                .ok_or_else(|| "client app seq overflow".to_string())?;
            let (ct, tag_slice) = body.split_at(body.len() - 16);
            let tag: [u8; 16] = tag_slice.try_into().unwrap();
            let plain = self
                .peer
                .decrypt_envelope_record(&nonce, &aad, ct, &tag)
                .await?;
            let mut end = plain.len();
            while end > 0 && plain[end - 1] == 0 {
                end -= 1;
            }
            if end == 0 {
                continue;
            }
            let inner_type = plain[end - 1];
            if inner_type == TLS_CONTENT_ALERT {
                return Ok(None);
            }
            if inner_type == TLS_CONTENT_APPLICATION_DATA {
                return Ok(Some(plain[..end - 1].to_vec()));
            }
        }
    }

    /// Permanently latches the session into `SealedRecordMode` on both `mx-1` and `mx-2`,
    /// sealing `client_app_key_a` and `client_app_key_b` to the recipient's Hybrid PQ V4 key.
    pub async fn enter_sealed_record_data_with_kt(
        &mut self,
        epoch: u32,
        x25519_pub: &[u8; 32],
        mlkem768_ek: &[u8; 1184],
        kt_proof: Option<&JsonValue>,
    ) -> Result<(JsonValue, JsonValue), String> {
        self.peer
            .enter_sealed_record_data_with_kt(epoch, x25519_pub, mlkem768_ek, kt_proof)
            .await
    }

    /// Reads raw TLS 1.3 `AES-128-GCM` records untouched into RAM until the tiny
    /// 2-block 2PC EOD detector sees `\r\n.\r\n` (zero per-block Yao GC on the body).
    pub async fn read_sealed_records_to_eod(
        &mut self,
        max_bytes: usize,
    ) -> Result<SealedRecordsDataOutput, String> {
        struct PendingTailMeta {
            seq: u64,
            nonce: [u8; 12],
            ct_len: usize,
            tail_ct: Vec<u8>,
        }

        let start_seq = self.client_app_seq;
        let mut records: Vec<SealedTls13Record> = Vec::new();
        let mut total_bytes: usize = 0;
        let mut prev_meta: Option<PendingTailMeta> = None;
        let mut cur_meta: Option<PendingTailMeta> = None;
        let mut last_checked_seq: Option<u64> = None;

        loop {
            // Once at least one record has arrived, wait only briefly (25ms) for the
            // next back-to-back record in a multi-record stream; when the sender pauses
            // (waiting for SMTP `250 OK`), check ONLY the trailing 1-2 AES blocks for EOD!
            let next_rec = if cur_meta.is_some() {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(25),
                    read_tls_record(&mut self.stream),
                )
                .await
                {
                    Ok(res) => Some(res?),
                    Err(_) => None,
                }
            } else {
                Some(read_tls_record(&mut self.stream).await?)
            };

            if let Some((ctype, aad, body)) = next_rec {
                if ctype == TLS_CONTENT_CHANGE_CIPHER_SPEC {
                    continue;
                }
                if ctype != TLS_CONTENT_APPLICATION_DATA || body.len() < 17 {
                    return Err("unexpected TLS record during sealed-record DATA".to_string());
                }
                if records.len() >= MAX_SEALED_TLS13_RECORDS {
                    return Err(SPLIT_MX_DATA_SIZE_EXCEEDED_ERR.to_string());
                }
                let ct_len = body.len() - 16;
                total_bytes = total_bytes.saturating_add(ct_len);
                if total_bytes > max_bytes {
                    return Err(SPLIT_MX_DATA_SIZE_EXCEEDED_ERR.to_string());
                }
                let seq = self.client_app_seq;
                let nonce = compute_record_nonce(&self.client_app_iv, seq);
                self.client_app_seq = self
                    .client_app_seq
                    .checked_add(1)
                    .ok_or_else(|| "client app seq overflow".to_string())?;

                let last_blk = (ct_len - 1) / 16;
                let first_blk = last_blk.saturating_sub(1);
                let tail_ct = body[first_blk * 16..ct_len].to_vec();

                records.push(SealedTls13Record {
                    aad_b64: BASE64.encode(&aad),
                    body_b64: BASE64.encode(&body),
                });
                prev_meta = cur_meta.take();
                cur_meta = Some(PendingTailMeta {
                    seq,
                    nonce,
                    ct_len,
                    tail_ct,
                });
                continue;
            }

            // Sender paused: check the latest record (and previous record if latest is < 32B
            // so `\r\n.\r\n` could straddle the record boundary).
            let Some(cur) = cur_meta.take() else {
                continue;
            };
            if let Some(prev) = prev_meta.take()
                && cur.ct_len < 32
                && last_checked_seq.is_none_or(|s| prev.seq > s)
            {
                let reset = last_checked_seq.is_some_and(|s| prev.seq != s + 1);
                let is_eod = self
                    .peer
                    .check_sealed_record_eod(
                        prev.seq,
                        &prev.nonce,
                        prev.ct_len,
                        &prev.tail_ct,
                        reset,
                    )
                    .await?;
                last_checked_seq = Some(prev.seq);
                if is_eod {
                    return Ok(SealedRecordsDataOutput {
                        start_seq,
                        client_app_iv: self.client_app_iv,
                        records,
                    });
                }
            }

            if last_checked_seq.is_none_or(|s| cur.seq > s) {
                let reset = last_checked_seq.is_some_and(|s| cur.seq != s + 1);
                let is_eod = self
                    .peer
                    .check_sealed_record_eod(cur.seq, &cur.nonce, cur.ct_len, &cur.tail_ct, reset)
                    .await?;
                last_checked_seq = Some(cur.seq);
                if is_eod {
                    return Ok(SealedRecordsDataOutput {
                        start_seq,
                        client_app_iv: self.client_app_iv,
                        records,
                    });
                }
            }
            // Not EOD yet (transient network stall): wait for the next TLS record!
        }
    }

    /// Requests `mx-2` to open its `client_app_key` share (after `mx-2` independently
    /// verifies that the envelope `RCPT TO` has no Hybrid PQ V4 mailbox key) and hands
    /// back a local TLS 1.3 duplex bridge over the exact same client TCP stream.
    ///
    /// On refusal or error, returns `(self, err)` so the caller can still send a clean
    /// SMTP `451` reply over `server_app_key` before closing.
    pub async fn into_plaintext_fallback(
        mut self,
    ) -> Result<LocalTls13Bridge, (Self, String)>
    where
        S: Send + 'static,
    {
        let full_key = match self.peer.open_plaintext_fallback().await {
            Ok(k) => k,
            Err(e) => return Err((self, e)),
        };
        let unbound = match UnboundKey::new(&AES_128_GCM, &*full_key) {
            Ok(u) => u,
            Err(_) => {
                return Err((self, "invalid reconstructed AES-128-GCM client key".to_string()));
            }
        };
        let client_app_key = LessSafeKey::new(unbound);
        let client_app_iv = self.client_app_iv;
        let mut client_app_seq = self.client_app_seq;
        let server_app_key = self.server_app_key;
        let server_app_iv = self.server_app_iv;
        let mut server_app_seq = self.server_app_seq;

        let (app_stream, bridge_stream) = tokio::io::duplex(65_536);
        let (mut raw_r, mut raw_w) = tokio::io::split(self.stream);
        let (mut bridge_r, mut bridge_w) = tokio::io::split(bridge_stream);

        let read_task = tokio::spawn(async move {
            loop {
                let (ctype, aad, body) = match read_tls_record(&mut raw_r).await {
                    Ok(rec) => rec,
                    Err(_) => break,
                };
                if ctype == TLS_CONTENT_CHANGE_CIPHER_SPEC {
                    continue;
                }
                if ctype == TLS_CONTENT_ALERT {
                    break;
                }
                if ctype != TLS_CONTENT_APPLICATION_DATA || body.len() < 17 {
                    break;
                }
                let Ok((inner_type, mut plain)) = decrypt_tls13_record_local(
                    &client_app_key,
                    &client_app_iv,
                    &mut client_app_seq,
                    &aad,
                    &body,
                ) else {
                    break;
                };
                if inner_type == TLS_CONTENT_ALERT {
                    zeroize_with_fence(&mut plain);
                    break;
                }
                if inner_type == TLS_CONTENT_APPLICATION_DATA && !plain.is_empty() {
                    let write_res = bridge_w.write_all(&plain).await;
                    zeroize_with_fence(&mut plain);
                    if write_res.is_err() {
                        break;
                    }
                } else {
                    zeroize_with_fence(&mut plain);
                }
            }
            let _ = bridge_w.shutdown().await;
        });

        let write_task = tokio::spawn(async move {
            let mut buf = [0u8; 16_384];
            loop {
                let n = match bridge_r.read(&mut buf).await {
                    Ok(0) => {
                        if let Ok(rec) = encrypt_tls13_record(
                            &server_app_key,
                            &server_app_iv,
                            &mut server_app_seq,
                            TLS_CONTENT_ALERT,
                            &[1, 0],
                        ) {
                            let _ = raw_w.write_all(&rec).await;
                            let _ = raw_w.flush().await;
                        }
                        break;
                    }
                    Ok(n) => n,
                    Err(_) => break,
                };
                let Ok(rec) = encrypt_tls13_record(
                    &server_app_key,
                    &server_app_iv,
                    &mut server_app_seq,
                    TLS_CONTENT_APPLICATION_DATA,
                    &buf[..n],
                ) else {
                    break;
                };
                if raw_w.write_all(&rec).await.is_err() || raw_w.flush().await.is_err() {
                    break;
                }
            }
            let _ = raw_w.shutdown().await;
        });

        Ok(LocalTls13Bridge {
            stream: app_stream,
            read_task,
            write_task,
        })
    }

    pub async fn close(self) {
        self.peer.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enclave_tls::load_or_generate_enclave_tls;
    use crate::split_mx::SplitMxPeerServer;

    fn unwrap_sealed_records_for_test(
        recipient_kp: &elektrine_core::IndependentEpochKeypair,
        sealed_a: &JsonValue,
        sealed_b: &JsonValue,
        out: &SealedRecordsDataOutput,
    ) -> Vec<u8> {
        let blob_a = BASE64
            .decode(sealed_a["blob"].as_str().unwrap().as_bytes())
            .unwrap();
        let blob_b = BASE64
            .decode(sealed_b["blob"].as_str().unwrap().as_bytes())
            .unwrap();
        let pt_a = elektrine_core::unseal_mailbox_hybrid_v4(
            recipient_kp.secret_bundle(),
            &blob_a,
            elektrine_core::SPLIT_MX_KEY_SHARE_A_KIND,
        )
        .unwrap();
        let pt_b = elektrine_core::unseal_mailbox_hybrid_v4(
            recipient_kp.secret_bundle(),
            &blob_b,
            elektrine_core::SPLIT_MX_KEY_SHARE_B_KIND,
        )
        .unwrap();
        let json_a: JsonValue = serde_json::from_slice(&pt_a).unwrap();
        let json_b: JsonValue = serde_json::from_slice(&pt_b).unwrap();
        let share_a = BASE64
            .decode(json_a["key_share_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let share_b = BASE64
            .decode(json_b["key_share_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let mut full_key = [0u8; 16];
        for i in 0..16 {
            full_key[i] = share_a[i] ^ share_b[i];
        }
        let cipher = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &full_key).unwrap());
        let mut smtp_stream = Vec::new();
        for (idx, rec) in out.records.iter().enumerate() {
            let aad = BASE64.decode(rec.aad_b64.as_bytes()).unwrap();
            let mut body = BASE64.decode(rec.body_b64.as_bytes()).unwrap();
            let nonce = compute_record_nonce(&out.client_app_iv, out.start_seq + idx as u64);
            let plain = cipher
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&aad[..]),
                    &mut body,
                )
                .unwrap();
            let mut end = plain.len();
            while end > 0 && plain[end - 1] == 0 {
                end -= 1;
            }
            assert_eq!(plain[end - 1], 0x17);
            smtp_stream.extend_from_slice(&plain[..end - 1]);
        }
        smtp_stream
    }
    use elektrine_core::{IndependentEpochKeypair, KeyEpoch, unseal_mailbox_hybrid_v4};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    #[derive(Debug)]
    struct AcceptTestCert;

    impl ServerCertVerifier for AcceptTestCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[tokio::test]
    async fn real_rustls_tls13_client_completes_2pc_split_mx_smtp_with_zero_single_node_plaintext()
    {
        // 1. Start mx-2 (Secondary) on its own independent TCP listener
        let hmac_key = b"split-mx-test-wireguard-hmac-key-32b".to_vec();
        let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap().to_string();
        let peer_srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = peer_srv.serve(peer_listener).await;
        });

        // 2. Generate MX enclave TLS certificate (ECDSA P-384)
        let mat = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&mat.priv_key).unwrap();
        let cert_key = Arc::new(CertifiedKey::new(mat.certs, signing_key));

        // 3. Generate recipient's Hybrid PQ V4 (X25519 + ML-KEM-768) mailbox keypair
        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(7).unwrap()).unwrap();
        let recipient_xpub = recipient_kp.public_bundle().x25519_pk;
        let recipient_ek = recipient_kp.public_bundle().mlkem768_ek;

        // 4. Start mx-1 (Primary) SMTP listener
        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();

        let expected_email = b"From: alice@gmail.com\r\nTo: bob@elektrine.com\r\nSubject: Zero single-node plaintext\r\n\r\nHello from a genuine rustls TLS 1.3 client over interactive 2PC-TLS Split-MX!\r\n.\r\n";

        let mx1_task = tokio::spawn(async move {
            let (tcp, _) = smtp_listener.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                tcp,
                SplitMxServerIdentity::Local(cert_key),
                &peer_addr,
                &hmac_key,
            )
            .await
            .expect("2PC-TLS 1.3 handshake must succeed with real rustls client") else {
                panic!("expected 2PC-TLS 1.3 acceptance, not fallback");
            };

            tls.write_server_app(b"220 mx.elektrine.com ESMTP\r\n")
                .await
                .unwrap();

            let cmd_ehlo = tls.read_envelope_app().await.unwrap().unwrap();
            assert_eq!(cmd_ehlo, b"EHLO mail.gmail.com\r\n");
            tls.write_server_app(b"250 mx.elektrine.com\r\n")
                .await
                .unwrap();

            let cmd_data = tls.read_envelope_app().await.unwrap().unwrap();
            assert_eq!(cmd_data, b"DATA\r\n");

            // Permanently latch mx-2 into SealedRecordMode before sending 354!
            let (sealed_a, sealed_b) = tls
                .enter_sealed_record_data_with_kt(7, &recipient_xpub, &recipient_ek, None)
                .await
                .unwrap();
            tls.write_server_app(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await
                .unwrap();

            let sealed_out = tls.read_sealed_records_to_eod(1024 * 1024).await.unwrap();
            tls.write_server_app(b"250 2.0.0 Ok: 2PC split-MX sealed\r\n")
                .await
                .unwrap();

            // Verify one-way ratchet: requesting envelope decryption after SealedRecordMode MUST FAIL!
            let ratchet_attempt = tls
                .peer
                .decrypt_envelope_record(&[0u8; 12], &[0x17, 3, 3, 0, 20], &[0u8; 4], &[0u8; 16])
                .await;
            assert!(
                ratchet_attempt.is_err(),
                "mx-2 must refuse envelope opening after entering SealedRecordMode"
            );

            tls.close().await;
            (sealed_a, sealed_b, sealed_out)
        });

        // 5. Connect a REAL third-party rustls TLS 1.3 client!
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let cli_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptTestCert))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cli_cfg));

        let tcp_cli = TcpStream::connect(smtp_addr).await.unwrap();
        let mut cli_tls = connector
            .connect(ServerName::try_from("mx.elektrine.com").unwrap(), tcp_cli)
            .await
            .expect("rustls TLS 1.3 client must verify 2PC-TLS server handshake");

        let mut buf = [0u8; 256];
        let n = cli_tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"220 mx.elektrine.com ESMTP\r\n");

        cli_tls.write_all(b"EHLO mail.gmail.com\r\n").await.unwrap();
        cli_tls.flush().await.unwrap();
        let n = cli_tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"250 mx.elektrine.com\r\n");

        cli_tls.write_all(b"DATA\r\n").await.unwrap();
        cli_tls.flush().await.unwrap();
        let n = cli_tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"354 End data with <CR><LF>.<CR><LF>\r\n");

        cli_tls.write_all(expected_email).await.unwrap();
        cli_tls.flush().await.unwrap();
        let n = cli_tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"250 2.0.0 Ok: 2PC split-MX sealed\r\n");

        let (sealed_a, sealed_b, sealed_out) = mx1_task.await.unwrap();
        srv_handle.abort();

        // 6. Recipient unseals both key shares and decrypts the untouched TLS 1.3 records!
        let recovered = unwrap_sealed_records_for_test(&recipient_kp, &sealed_a, &sealed_b, &sealed_out);
        assert_eq!(recovered.as_slice(), expected_email.as_slice());
    }

    async fn run_threshold_rustls_e2e_test(
        mx1_id: crate::split_mx::SplitMxThresholdTlsIdentity,
        mx2_id: crate::split_mx::SplitMxThresholdTlsIdentity,
        cert_der: Vec<u8>,
    ) {
        run_threshold_rustls_e2e_test_with_hrr(mx1_id, mx2_id, cert_der, false).await;
    }

    async fn run_threshold_rustls_e2e_test_with_hrr(
        mx1_id: crate::split_mx::SplitMxThresholdTlsIdentity,
        mx2_id: crate::split_mx::SplitMxThresholdTlsIdentity,
        cert_der: Vec<u8>,
        force_hrr: bool,
    ) {
        let hmac_key = b"split-mx-threshold-certverify-key-32b".to_vec();
        let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap().to_string();
        let peer_srv = Arc::new(
            SplitMxPeerServer::new_with_threshold_tls(hmac_key.clone(), Some(mx2_id))
                .with_require_kt(false),
        );
        let srv_handle = tokio::spawn(async move {
            let _ = peer_srv.serve(peer_listener).await;
        });

        let bundle = Arc::new(
            crate::split_mx::SplitMxThresholdCertBundle::new(
                vec![CertificateDer::from(cert_der)],
                mx1_id,
            )
            .unwrap(),
        );
        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(9).unwrap()).unwrap();
        let recipient_xpub = recipient_kp.public_bundle().x25519_pk;
        let recipient_ek = recipient_kp.public_bundle().mlkem768_ek;

        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();
        let expected_email = b"From: alice@gmail.com\r\nSubject: Zero TLS key on any MX\r\n\r\n2-of-2 threshold CertVerify + 2PC-TLS 1.3!\r\n.\r\n";

        let mx1_task = tokio::spawn(async move {
            let (tcp, _) = smtp_listener.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                tcp,
                SplitMxServerIdentity::Threshold(bundle),
                &peer_addr,
                &hmac_key,
            )
            .await
            .expect("2-of-2 threshold CertVerify handshake must succeed") else {
                panic!("expected 2PC-TLS 1.3 acceptance");
            };

            tls.write_server_app(b"220 mx.elektrine.com ESMTP\r\n")
                .await
                .unwrap();
            let ehlo = tls.read_envelope_app().await.unwrap().unwrap();
            assert_eq!(ehlo, b"EHLO mail.gmail.com\r\n");
            tls.write_server_app(b"250 mx.elektrine.com\r\n")
                .await
                .unwrap();

            let data_cmd = tls.read_envelope_app().await.unwrap().unwrap();
            assert_eq!(data_cmd, b"DATA\r\n");

            let (sealed_a, sealed_b) = tls
                .enter_sealed_record_data_with_kt(9, &recipient_xpub, &recipient_ek, None)
                .await
                .unwrap();
            tls.write_server_app(b"354 Go ahead\r\n").await.unwrap();

            let sealed_out = tls.read_sealed_records_to_eod(1024 * 1024).await.unwrap();
            tls.write_server_app(b"250 Ok\r\n").await.unwrap();
            tls.close().await;
            (sealed_a, sealed_b, sealed_out)
        });

        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
        if force_hrr {
            // Put SECP256R1 ahead of X25519 so rustls sends a P-256 initial key_share
            // and must complete an RFC 8446 HelloRetryRequest to X25519.
            provider.kx_groups = vec![
                rustls::crypto::ring::kx_group::SECP256R1,
                rustls::crypto::ring::kx_group::X25519,
            ];
        }
        let cli_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptTestCert))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cli_cfg));

        let tcp_cli = TcpStream::connect(smtp_addr).await.unwrap();
        let mut cli_tls = connector
            .connect(ServerName::try_from("mx.elektrine.com").unwrap(), tcp_cli)
            .await
            .expect("rustls TLS 1.3 client must strictly verify 2-of-2 threshold CertVerify");

        let mut buf = [0u8; 256];
        let _ = cli_tls.read(&mut buf).await.unwrap();
        cli_tls.write_all(b"EHLO mail.gmail.com\r\n").await.unwrap();
        cli_tls.flush().await.unwrap();
        let _ = cli_tls.read(&mut buf).await.unwrap();
        cli_tls.write_all(b"DATA\r\n").await.unwrap();
        cli_tls.flush().await.unwrap();
        let _ = cli_tls.read(&mut buf).await.unwrap();
        cli_tls.write_all(expected_email).await.unwrap();
        cli_tls.flush().await.unwrap();
        let n = cli_tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"250 Ok\r\n");

        let (sealed_a, sealed_b, sealed_out) = mx1_task.await.unwrap();
        srv_handle.abort();
        let recovered = unwrap_sealed_records_for_test(&recipient_kp, &sealed_a, &sealed_b, &sealed_out);
        assert_eq!(recovered.as_slice(), expected_email.as_slice());
    }

    #[tokio::test]
    async fn real_rustls_tls13_client_verifies_2of2_threshold_ecdsa_p256_certverify_with_zero_full_tls_key()
     {
        use crate::enclave_tls::{
            assemble_x509_v3_der, build_p256_spki_der, build_x509_v3_tbs_der,
            ecdsa_sha256_sig_alg_der,
        };
        use crate::split_mx::SplitMxThresholdTlsIdentity;
        use elektrine_core::{P256ThresholdKeyShare, PartyId};

        let (da, qa, ra, za) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        let (db, qb, rb, zb) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qa, &ra, &za).unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qb, &rb, &zb).unwrap();

        let key_a = Arc::new(
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::A, &da, &qb).unwrap(),
        );
        let key_b = Arc::new(
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::B, &db, &qa).unwrap(),
        );

        let spki = build_p256_spki_der(key_a.group_pubkey()).unwrap();
        let sig_alg = ecdsa_sha256_sig_alg_der();
        let tbs = build_x509_v3_tbs_der("mx.elektrine.com", &spki, &sig_alg).unwrap();
        // Self-signed test cert uses placeholder DER sig (AcceptTestCert verifies TLS 1.3 CertVerify strictly against leaf SPKI)
        let cert_der = assemble_x509_v3_der(
            &tbs,
            &sig_alg,
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
        );

        run_threshold_rustls_e2e_test(
            SplitMxThresholdTlsIdentity::P256(Arc::clone(&key_a)),
            SplitMxThresholdTlsIdentity::P256(Arc::clone(&key_b)),
            cert_der.clone(),
        )
        .await;

        // Also exercise RFC 8446 HelloRetryRequest (client sends non-X25519 key_share first,
        // e.g. X25519MLKEM768 or SECP256R1) with 2-of-2 threshold CertVerify.
        run_threshold_rustls_e2e_test_with_hrr(
            SplitMxThresholdTlsIdentity::P256(key_a),
            SplitMxThresholdTlsIdentity::P256(key_b),
            cert_der,
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn real_rustls_tls13_client_verifies_2of2_frost_ed25519_certverify_with_zero_full_tls_key()
     {
        use crate::enclave_tls::{
            assemble_x509_v3_der, build_ed25519_spki_der, build_x509_v3_tbs_der,
            ed25519_sig_alg_der,
        };
        use crate::split_mx::SplitMxThresholdTlsIdentity;
        use elektrine_core::{frost_dkg_finalize, frost_dkg_round1, frost_dkg_round2_shares};

        let (sec1, pkg1) = frost_dkg_round1(1, 2, 2).unwrap();
        let (sec2, pkg2) = frost_dkg_round1(2, 2, 2).unwrap();
        let sh1 = frost_dkg_round2_shares(&sec1).unwrap();
        let sh2 = frost_dkg_round2_shares(&sec2).unwrap();
        let r1 = vec![pkg1, pkg2];

        let mut to1 = Vec::new();
        let mut to2 = Vec::new();
        for s in sh1.into_iter().chain(sh2.into_iter()) {
            if s.recipient_id == 1 {
                to1.push(s);
            } else {
                to2.push(s);
            }
        }
        let (key1, vks1) = frost_dkg_finalize(sec1, &r1, &to1).unwrap();
        let (key2, vks2) = frost_dkg_finalize(sec2, &r1, &to2).unwrap();
        assert_eq!(key1.group_public_key_bytes(), key2.group_public_key_bytes());

        let spki = build_ed25519_spki_der(&key1.group_public_key_bytes());
        let sig_alg = ed25519_sig_alg_der();
        let tbs = build_x509_v3_tbs_der("mx.elektrine.com", &spki, &sig_alg).unwrap();
        let cert_der = assemble_x509_v3_der(&tbs, &sig_alg, &[0u8; 64]);

        run_threshold_rustls_e2e_test(
            SplitMxThresholdTlsIdentity::FrostEd25519 {
                share: Arc::new(key1),
                peer_verifying_share: vks1[&2],
            },
            SplitMxThresholdTlsIdentity::FrostEd25519 {
                share: Arc::new(key2),
                peer_verifying_share: vks2[&1],
            },
            cert_der,
        )
        .await;
    }

    #[tokio::test]
    async fn malicious_mx1_cannot_bypass_mx2_unilateral_data_ratchet_or_decrypt_headers_in_envelope()
     {
        let hmac_key = b"split-mx-adversarial-ratchet-key-32b".to_vec();
        let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap().to_string();
        let peer_srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()));
        let srv_handle = tokio::spawn(async move {
            let _ = peer_srv.serve(peer_listener).await;
        });

        let mat = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&mat.priv_key).unwrap();
        let cert_key = Arc::new(CertifiedKey::new(mat.certs, signing_key));

        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();

        let peer_addr_c = peer_addr.clone();
        let hmac_c = hmac_key.clone();
        let ck_c = Arc::clone(&cert_key);

        // Case 1: Malicious mx-1 skips enter_blind_data after DATA\r\n and tries to read email body in Envelope mode
        let mx1_case1 = tokio::spawn(async move {
            let (tcp, _) = smtp_listener.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                tcp,
                SplitMxServerIdentity::Local(ck_c),
                &peer_addr_c,
                &hmac_c,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls.write_server_app(b"220 mx\r\n").await.unwrap();
            let cmd = tls.read_envelope_app().await.unwrap().unwrap();
            assert_eq!(cmd, b"DATA\r\n");
            // Maliciously skip enter_blind_data and send 354 anyway!
            tls.write_server_app(b"354 Go ahead\r\n").await.unwrap();
            // Attempt to decrypt the email body via Envelope mode -> mx-2 MUST reject!
            let leak_attempt = tls.read_envelope_app().await;
            assert!(
                leak_attempt.is_err(),
                "mx-2 must unilaterally close envelope mode upon seeing DATA\\r\\n"
            );
            // Case 2: Non-envelope email header sent before DATA -> mx-2 rejects BEFORE sending ks_b!
            let (tcp2, _) = smtp_listener.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls2) = accept_split_mx_tls13(
                tcp2,
                SplitMxServerIdentity::Local(cert_key),
                &peer_addr,
                &hmac_key,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls2.write_server_app(b"220 mx\r\n").await.unwrap();
            let header_attempt = tls2.read_envelope_app().await;
            assert!(
                header_attempt.is_err(),
                "mx-2 must reject non-SMTP header lines before releasing ks_b"
            );
        });

        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let cli_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptTestCert))
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(cli_cfg);

        // Client 1: sends DATA\r\n then secret email body
        let mut c1 = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr).await.unwrap(),
            )
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let _ = c1.read(&mut buf).await.unwrap();
        c1.write_all(b"DATA\r\n").await.unwrap();
        c1.flush().await.unwrap();
        let _ = c1.read(&mut buf).await.unwrap();
        c1.write_all(b"From: alice@gmail.com\r\nSubject: Secret\r\n\r\nBody\r\n.\r\n")
            .await
            .unwrap();
        c1.flush().await.unwrap();

        // Client 2: sends raw RFC 5322 header directly without DATA
        let mut c2 = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr).await.unwrap(),
            )
            .await
            .unwrap();
        let _ = c2.read(&mut buf).await.unwrap();
        c2.write_all(b"From: alice@gmail.com\r\n").await.unwrap();
        c2.flush().await.unwrap();

        mx1_case1.await.unwrap();
        srv_handle.abort();
    }

    #[tokio::test]
    async fn mx2_verifies_recipient_kt_proof_on_enter_blind_data_and_strips_tls13_zero_padding() {
        use ed25519_dalek::{Signer, SigningKey};

        let kt_signing = SigningKey::from_bytes(&[0x5Au8; 32]);
        let kt_verifying = kt_signing.verifying_key();

        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(5).unwrap()).unwrap();
        let recipient_xpub = recipient_kp.public_bundle().x25519_pk;
        let recipient_ek = recipient_kp.public_bundle().mlkem768_ek;

        let attacker_kp = IndependentEpochKeypair::generate(KeyEpoch::new(5).unwrap()).unwrap();
        let attacker_xpub = attacker_kp.public_bundle().x25519_pk;
        let attacker_ek = attacker_kp.public_bundle().mlkem768_ek;

        let mut combined_pk = Vec::with_capacity(32 + 1184);
        combined_pk.extend_from_slice(&recipient_xpub);
        combined_pk.extend_from_slice(&recipient_ek);
        let fp: [u8; 32] = Sha256::digest(&combined_pk).into();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let addr_hash: [u8; 32] = Sha256::digest(b"elektrine-kt:bob@elektrine.com").into();
        let mut leaf = Vec::new();
        leaf.push(2u8);
        leaf.extend_from_slice(&addr_hash);
        leaf.push(3u8);
        leaf.push(5u8);
        leaf.push(fp.len() as u8);
        leaf.extend_from_slice(&fp);
        leaf.extend_from_slice(&now_ms.to_be_bytes());
        let mut leaf_hasher = Sha256::new();
        leaf_hasher.update([0x00u8]);
        leaf_hasher.update(&leaf);
        let root: [u8; 32] = leaf_hasher.finalize().into();

        let mut sth_msg = Vec::new();
        sth_msg.extend_from_slice(b"elektrine-kt-head-v1");
        sth_msg.extend_from_slice(&1u64.to_be_bytes());
        sth_msg.extend_from_slice(&root);
        sth_msg.extend_from_slice(&now_ms.to_be_bytes());
        let sig = kt_signing.sign(&sth_msg);

        let valid_kt_proof = serde_json::json!({
            "epoch": 5,
            "head": {
                "size": 1,
                "timestamp": now_ms,
                "root": data_encoding::BASE64.encode(&root),
                "signature": data_encoding::BASE64.encode(&sig.to_bytes()),
            },
            "proof": {
                "epoch": 5,
                "leaf": data_encoding::BASE64.encode(&leaf),
                "position": 0,
                "path": [],
            }
        });

        let hmac_key = b"split-mx-kt-and-padding-test-key-32b".to_vec();
        let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap().to_string();
        let peer_srv =
            Arc::new(SplitMxPeerServer::new(hmac_key.clone()).with_kt_verifying_key(kt_verifying));
        let srv_handle = tokio::spawn(async move {
            let _ = peer_srv.serve(peer_listener).await;
        });

        let mat = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&mat.priv_key).unwrap();
        let cert_key = Arc::new(CertifiedKey::new(mat.certs, signing_key));

        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();

        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let cli_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptTestCert))
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(cli_cfg);

        // Case 1: Compromised mx-1 tries to substitute attacker's PQ key with bob's KT proof -> REJECTED!
        let peer_addr_1 = peer_addr.clone();
        let hmac_1 = hmac_key.clone();
        let ck_1 = Arc::clone(&cert_key);
        let kt_1 = valid_kt_proof.clone();
        let mx1_forged = tokio::spawn(async move {
            let (tcp, _) = smtp_listener.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                tcp,
                SplitMxServerIdentity::Local(ck_1),
                &peer_addr_1,
                &hmac_1,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls.write_server_app(b"220 mx\r\n").await.unwrap();
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"MAIL FROM:<alice@gmail.com>\r\n"
            );
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"RCPT TO:<bob@elektrine.com>\r\n"
            );
            assert_eq!(tls.read_envelope_app().await.unwrap().unwrap(), b"DATA\r\n");
            let forged_res = tls
                .enter_sealed_record_data_with_kt(5, &attacker_xpub, &attacker_ek, Some(&kt_1))
                .await;
            assert!(
                forged_res.is_err(),
                "mx-2 must reject attacker-substituted PQ key when KT key is configured"
            );
        });

        let mut c1 = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr).await.unwrap(),
            )
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let _ = c1.read(&mut buf).await.unwrap();
        c1.write_all(b"MAIL FROM:<alice@gmail.com>\r\n")
            .await
            .unwrap();
        c1.flush().await.unwrap();
        c1.write_all(b"RCPT TO:<bob@elektrine.com>\r\n")
            .await
            .unwrap();
        c1.flush().await.unwrap();
        c1.write_all(b"DATA\r\n").await.unwrap();
        c1.flush().await.unwrap();
        mx1_forged.await.unwrap();

        // Case 2: Valid KT proof succeeds AND decrypt_blind_data_record strips RFC 8446 trailing 0x00 padding!
        let peer_addr_2 = peer_addr.clone();
        let hmac_2 = hmac_key.clone();
        let ck_2 = Arc::clone(&cert_key);
        let kt_2 = valid_kt_proof.clone();
        let smtp_listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr_2 = smtp_listener_2.local_addr().unwrap();
        let expected_body = b"Subject: Padded\r\n\r\nHello with RFC 8446 padding!\r\n.\r\n";

        let mx1_valid = tokio::spawn(async move {
            let (tcp, _) = smtp_listener_2.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                tcp,
                SplitMxServerIdentity::Local(ck_2),
                &peer_addr_2,
                &hmac_2,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls.write_server_app(b"220 mx\r\n").await.unwrap();
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"MAIL FROM:<alice@gmail.com>\r\n"
            );
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"RCPT TO:<bob@elektrine.com>\r\n"
            );
            assert_eq!(tls.read_envelope_app().await.unwrap().unwrap(), b"DATA\r\n");
            let (sealed_a, sealed_b) = tls
                .enter_sealed_record_data_with_kt(5, &recipient_xpub, &recipient_ek, Some(&kt_2))
                .await
                .expect("valid KT proof for bob@elektrine.com must pass mx-2 verification");
            tls.write_server_app(b"354 Go\r\n").await.unwrap();
            let sealed_out = tls.read_sealed_records_to_eod(1024 * 1024).await.unwrap();
            tls.write_server_app(b"250 Ok\r\n").await.unwrap();
            tls.close().await;
            (sealed_a, sealed_b, sealed_out)
        });

        let mut c2 = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr_2).await.unwrap(),
            )
            .await
            .unwrap();
        let _ = c2.read(&mut buf).await.unwrap();
        c2.write_all(b"MAIL FROM:<alice@gmail.com>\r\n")
            .await
            .unwrap();
        c2.flush().await.unwrap();
        c2.write_all(b"RCPT TO:<bob@elektrine.com>\r\n")
            .await
            .unwrap();
        c2.flush().await.unwrap();
        c2.write_all(b"DATA\r\n").await.unwrap();
        c2.flush().await.unwrap();
        let _ = c2.read(&mut buf).await.unwrap();
        c2.write_all(expected_body).await.unwrap();
        c2.flush().await.unwrap();
        let n = c2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"250 Ok\r\n");

        let (sealed_a, sealed_b, sealed_out) = mx1_valid.await.unwrap();
        let recovered = unwrap_sealed_records_for_test(&recipient_kp, &sealed_a, &sealed_b, &sealed_out);
        assert_eq!(recovered.as_slice(), expected_body.as_slice());

        srv_handle.abort();
    }

    #[tokio::test]
    async fn mx2_verifies_monarch_blind_route_vrf_kt_proof_on_enter_blind_data() {
        use ed25519_dalek::{Signer, SigningKey};
        use elektrine_core::{
            kt_vrf_key_commitment, parse_r255_point, parse_r255_scalar_le, r255_hash_to_point,
            r255_vrf_prove,
        };
        use tokio::io::{AsyncBufReadExt, BufReader};

        let _ = rustls::crypto::ring::default_provider().install_default();

        // Fixed Monarch VOPRF oracle scalar k for mock POST /api/mta/blind-route.
        let mut oracle_sk_bytes = [0u8; 32];
        oracle_sk_bytes[0] = 0x37;
        oracle_sk_bytes[31] = 0x02;
        let oracle_sk = parse_r255_scalar_le(&oracle_sk_bytes).unwrap();

        let blind_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blind_addr = blind_listener.local_addr().unwrap();
        let blind_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let blind_calls_srv = Arc::clone(&blind_calls);
        let blind_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = blind_listener.accept().await else {
                    break;
                };
                let calls = Arc::clone(&blind_calls_srv);
                tokio::spawn(async move {
                    let (rh, mut wh) = stream.into_split();
                    let mut reader = BufReader::new(rh);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                    let mut body_bytes = vec![0u8; content_len];
                    if reader.read_exact(&mut body_bytes).await.is_err() {
                        return;
                    }
                    let body: JsonValue = serde_json::from_slice(&body_bytes).unwrap();
                    assert!(
                        req_line.starts_with("POST /api/mta/blind-route "),
                        "unexpected request to mock blind-route: {req_line}"
                    );
                    assert!(
                        body.get("email").is_none(),
                        "blind-route request must never leak plaintext email"
                    );
                    let pt_b64 = body["blinded_point"].as_str().unwrap();
                    let pt_vec = data_encoding::BASE64.decode(pt_b64.as_bytes()).unwrap();
                    let pt_arr: [u8; 32] = pt_vec.try_into().unwrap();
                    let blinded = parse_r255_point(&pt_arr).unwrap();
                    let evaluated = (blinded * oracle_sk).compress().to_bytes();
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let resp_body = serde_json::to_vec(&serde_json::json!({
                        "evaluated_point": data_encoding::BASE64.encode(&evaluated),
                    }))
                    .unwrap();
                    let resp_head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = wh.write_all(resp_head.as_bytes()).await;
                    let _ = wh.write_all(&resp_body).await;
                });
            }
        });

        let kt_signing = SigningKey::from_bytes(&[0x73u8; 32]);
        let kt_verifying = kt_signing.verifying_key();
        let mut vrf_sk_le = [0u8; 32];
        vrf_sk_le[0] = 0x2a;
        vrf_sk_le[31] = 0x01;

        let recipient_kp = IndependentEpochKeypair::generate(KeyEpoch::new(1).unwrap()).unwrap();
        let recipient_xpub = recipient_kp.public_bundle().x25519_pk;
        let recipient_ek = recipient_kp.public_bundle().mlkem768_ek;

        let mut combined_pk = Vec::with_capacity(32 + 1184);
        combined_pk.extend_from_slice(&recipient_xpub);
        combined_pk.extend_from_slice(&recipient_ek);
        let fp: [u8; 32] = Sha256::digest(&combined_pk).into();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        let make_monarch_vrf_kt_proof = |canonical_email: &str| {
            let unblinded = (r255_hash_to_point("email", canonical_email.as_bytes()) * oracle_sk)
                .compress()
                .to_bytes();
            let kt_target = format!(
                "monarch-blind-route:{}",
                data_encoding::HEXLOWER.encode(&unblinded)
            );
            let (vrf_proof, vrf_index, vrf_pub) = r255_vrf_prove(&vrf_sk_le, &kt_target).unwrap();
            let mut endorse_msg = Vec::with_capacity(23 + 32);
            endorse_msg.extend_from_slice(b"elektrine-kt-vrf-key-v1");
            endorse_msg.extend_from_slice(&vrf_pub);
            let vrf_sig = kt_signing.sign(&endorse_msg);
            let commitment = kt_vrf_key_commitment(&vrf_index, 3u8, &fp);

            let mut leaf = Vec::with_capacity(75);
            leaf.push(3u8);
            leaf.extend_from_slice(&vrf_index);
            leaf.push(3u8);
            leaf.push(32u8);
            leaf.extend_from_slice(&commitment);
            leaf.extend_from_slice(&now_ms.to_be_bytes());

            let mut leaf_hasher = Sha256::new();
            leaf_hasher.update([0x00u8]);
            leaf_hasher.update(&leaf);
            let root: [u8; 32] = leaf_hasher.finalize().into();

            let mut sth_msg = Vec::new();
            sth_msg.extend_from_slice(b"elektrine-kt-head-v1");
            sth_msg.extend_from_slice(&1u64.to_be_bytes());
            sth_msg.extend_from_slice(&root);
            sth_msg.extend_from_slice(&now_ms.to_be_bytes());
            let sth_sig = kt_signing.sign(&sth_msg);

            serde_json::json!({
                "version": 3,
                "head": {
                    "size": 1,
                    "timestamp": now_ms,
                    "root": data_encoding::BASE64.encode(&root),
                    "signature": data_encoding::BASE64.encode(&sth_sig.to_bytes()),
                    "vrf_public_key": data_encoding::BASE64.encode(&vrf_pub),
                    "vrf_signature": data_encoding::BASE64.encode(&vrf_sig.to_bytes()),
                },
                "proof": {
                    "version": 3,
                    "leaf": data_encoding::BASE64.encode(&leaf),
                    "position": 0,
                    "path": [],
                    "vrf_index": data_encoding::BASE64.encode(&vrf_index),
                    "vrf_proof": data_encoding::BASE64.encode(&vrf_proof),
                    "vrf_public_key": data_encoding::BASE64.encode(&vrf_pub),
                    "vrf_signature": data_encoding::BASE64.encode(&vrf_sig.to_bytes()),
                }
            })
        };

        let alice_kt_proof = make_monarch_vrf_kt_proof("alice@murderkube.com");
        let bob_kt_proof = make_monarch_vrf_kt_proof("bob@murderkube.com");

        let mut bridge = crate::phoenix_bridge::PhoenixBridgeConfig::new(
            "mx2.elektrine.com".into(),
            format!("http://127.0.0.1:{}", blind_addr.port()),
            "test-api-key".into(),
            None,
            None,
            false,
            std::collections::HashSet::from(["elektrine.com".to_string(), "murderkube.com".to_string()]),
        )
        .unwrap();
        bridge.monarch_email_domains =
            std::collections::HashSet::from(["murderkube.com".to_string()]);
        let bridge = Arc::new(bridge);

        let hmac_key = b"split-mx-monarch-blind-kt-test-32b".to_vec();
        let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap().to_string();
        let peer_srv = Arc::new(
            SplitMxPeerServer::new(hmac_key.clone())
                .with_kt_verifying_key(kt_verifying)
                .with_phoenix_bridge(bridge),
        );
        let srv_handle = tokio::spawn(async move {
            let _ = peer_srv.serve(peer_listener).await;
        });

        let mat = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&mat.priv_key).unwrap();
        let cert_key = Arc::new(CertifiedKey::new(mat.certs, signing_key));

        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let cli_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptTestCert))
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(cli_cfg);

        // Case 1: Compromised mx-1 presents bob's blind-route KT proof for alice@murderkube.com -> REJECTED!
        let smtp_listener_1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr_1 = smtp_listener_1.local_addr().unwrap();
        let peer_addr_1 = peer_addr.clone();
        let hmac_1 = hmac_key.clone();
        let ck_1 = Arc::clone(&cert_key);
        let mx1_wrong_rcpt = tokio::spawn(async move {
            let (tcp, _) = smtp_listener_1.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                tcp,
                SplitMxServerIdentity::Local(ck_1),
                &peer_addr_1,
                &hmac_1,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls.write_server_app(b"220 mx\r\n").await.unwrap();
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"MAIL FROM:<sender@gmail.com>\r\n"
            );
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"RCPT TO:<alice+tag@murderkube.com>\r\n"
            );
            assert_eq!(tls.read_envelope_app().await.unwrap().unwrap(), b"DATA\r\n");
            let wrong_res = tls
                .enter_sealed_record_data_with_kt(
                    1,
                    &recipient_xpub,
                    &recipient_ek,
                    Some(&bob_kt_proof),
                )
                .await;
            assert!(
                wrong_res.is_err(),
                "mx-2 must reject mismatched Monarch blind-route KT proof"
            );
        });

        let mut c1 = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr_1).await.unwrap(),
            )
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let _ = c1.read(&mut buf).await.unwrap();
        c1.write_all(b"MAIL FROM:<sender@gmail.com>\r\n")
            .await
            .unwrap();
        c1.flush().await.unwrap();
        c1.write_all(b"RCPT TO:<alice+tag@murderkube.com>\r\n")
            .await
            .unwrap();
        c1.flush().await.unwrap();
        c1.write_all(b"DATA\r\n").await.unwrap();
        c1.flush().await.unwrap();
        mx1_wrong_rcpt.await.unwrap();

        // Case 2: Valid Monarch blind-route VRF KT proof passes mx-2 independently via /api/mta/blind-route!
        let smtp_listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr_2 = smtp_listener_2.local_addr().unwrap();
        let expected_body = b"Subject: Monarch\r\n\r\nHello Monarch over Split-MX!\r\n.\r\n";

        let mx1_valid = tokio::spawn(async move {
            let (tcp, _) = smtp_listener_2.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                tcp,
                SplitMxServerIdentity::Local(cert_key),
                &peer_addr,
                &hmac_key,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls.write_server_app(b"220 mx\r\n").await.unwrap();
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"MAIL FROM:<sender@gmail.com>\r\n"
            );
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"RCPT TO:<alice+tag@murderkube.com>\r\n"
            );
            assert_eq!(tls.read_envelope_app().await.unwrap().unwrap(), b"DATA\r\n");
            let (sealed_a, sealed_b) = tls
                .enter_sealed_record_data_with_kt(
                    1,
                    &recipient_xpub,
                    &recipient_ek,
                    Some(&alice_kt_proof),
                )
                .await
                .expect("valid Monarch blind-route VRF KT proof must pass mx-2");
            tls.write_server_app(b"354 Go\r\n").await.unwrap();
            let sealed_out = tls.read_sealed_records_to_eod(1024 * 1024).await.unwrap();
            tls.write_server_app(b"250 Ok\r\n").await.unwrap();
            tls.close().await;
            (sealed_a, sealed_b, sealed_out)
        });

        let mut c2 = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr_2).await.unwrap(),
            )
            .await
            .unwrap();
        let _ = c2.read(&mut buf).await.unwrap();
        c2.write_all(b"MAIL FROM:<sender@gmail.com>\r\n")
            .await
            .unwrap();
        c2.flush().await.unwrap();
        c2.write_all(b"RCPT TO:<alice+tag@murderkube.com>\r\n")
            .await
            .unwrap();
        c2.flush().await.unwrap();
        c2.write_all(b"DATA\r\n").await.unwrap();
        c2.flush().await.unwrap();
        let _ = c2.read(&mut buf).await.unwrap();
        c2.write_all(expected_body).await.unwrap();
        c2.flush().await.unwrap();
        let n = c2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"250 Ok\r\n");

        let (sealed_a, sealed_b, sealed_out) = mx1_valid.await.unwrap();
        let recovered =
            unwrap_sealed_records_for_test(&recipient_kp, &sealed_a, &sealed_b, &sealed_out);
        assert_eq!(recovered.as_slice(), expected_body.as_slice());
        assert!(
            blind_calls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "mx-2 must independently invoke /api/mta/blind-route for each session"
        );

        srv_handle.abort();
        blind_srv.abort();
    }

    #[tokio::test]
    async fn split_mx_verified_plaintext_fallback_delivers_non_pq_and_blocks_pq_downgrade() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let hmac_key = b"split-mx-plaintext-fallback-test-key".to_vec();

        // 1. Start mx-2 peer server whose verifier allows plain@elektrine.com
        //    and refuses pq@elektrine.com (simulating Hybrid PQ V4 mailbox).
        let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap().to_string();
        let peer_srv = Arc::new(
            SplitMxPeerServer::new(hmac_key.clone()).with_plaintext_fallback_verifier(
                |rcpt| async move { Ok(rcpt == "plain@elektrine.com") },
            ),
        );
        let srv_handle = tokio::spawn(async move {
            let _ = peer_srv.serve(peer_listener).await;
        });

        let mat = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&mat.priv_key).unwrap();
        let certified_key = Arc::new(CertifiedKey::new(mat.certs, signing_key));
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(certified_key.cert[0].clone()).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        // --- Case A: Plain non-encrypted recipient succeeds across multi-record DATA + QUIT ---
        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();
        let ck_a = Arc::clone(&certified_key);
        let peer_a = peer_addr.clone();
        let hmac_a = hmac_key.clone();

        // Build > 20 KB body to span multiple TLS 1.3 application records.
        let large_line = "Hello plain recipient without Hybrid PQ V4 key! ".repeat(450);
        let expected_email = format!(
            "From: alice@gmail.com\r\nTo: plain@elektrine.com\r\nSubject: Plain fallback\r\n\r\n{large_line}\r\n.\r\n"
        );

        let mx1_plain = tokio::spawn(async move {
            let (sock, _) = smtp_listener.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                sock,
                SplitMxServerIdentity::Local(ck_a),
                &peer_a,
                &hmac_a,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls.write_server_app(b"220 mx\r\n").await.unwrap();
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"MAIL FROM:<alice@gmail.com>\r\n"
            );
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"RCPT TO:<plain@elektrine.com>\r\n"
            );
            // Attempting plaintext fallback BEFORE DATA must be rejected by mx-2!
            let (mut tls, early_err) = match tls.into_plaintext_fallback().await {
                Ok(_) => panic!("mx-2 must refuse OpenPlaintextFallback before DATA"),
                Err(pair) => pair,
            };
            assert!(
                early_err.contains("immediately after DATA") || early_err.contains("closed") || !early_err.is_empty(),
                "unexpected early fallback err: {early_err}"
            );
            tls.write_server_app(b"451 4.3.0 early\r\n").await.unwrap();
            tls.close().await;
        });

        let mut c_early = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr).await.unwrap(),
            )
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let _ = c_early.read(&mut buf).await.unwrap();
        c_early
            .write_all(b"MAIL FROM:<alice@gmail.com>\r\n")
            .await
            .unwrap();
        c_early.flush().await.unwrap();
        c_early
            .write_all(b"RCPT TO:<plain@elektrine.com>\r\n")
            .await
            .unwrap();
        c_early.flush().await.unwrap();
        let n = c_early.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"451 4.3.0 early\r\n");
        mx1_plain.await.unwrap();

        // Now run the full valid plain recipient delivery after DATA.
        let smtp_listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr_2 = smtp_listener_2.local_addr().unwrap();
        let ck_b = Arc::clone(&certified_key);
        let peer_b = peer_addr.clone();
        let hmac_b = hmac_key.clone();

        let mx1_deliver = tokio::spawn(async move {
            let (sock, _) = smtp_listener_2.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                sock,
                SplitMxServerIdentity::Local(ck_b),
                &peer_b,
                &hmac_b,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls.write_server_app(b"220 mx\r\n").await.unwrap();
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"MAIL FROM:<alice@gmail.com>\r\n"
            );
            assert_eq!(
                tls.read_envelope_app().await.unwrap().unwrap(),
                b"RCPT TO:<plain@elektrine.com>\r\n"
            );
            assert_eq!(tls.read_envelope_app().await.unwrap().unwrap(), b"DATA\r\n");

            let bridge = match tls.into_plaintext_fallback().await {
                Ok(b) => b,
                Err((_, e)) => panic!("plain fallback must succeed for plain@elektrine.com: {e}"),
            };
            let (mut r, mut w, shutdown) = bridge.split();
            w.write_all(b"354 Go\r\n").await.unwrap();
            w.flush().await.unwrap();

            let mut received = Vec::new();
            let mut chunk = [0u8; 4096];
            while !received.ends_with(b"\r\n.\r\n") {
                let n = r.read(&mut chunk).await.unwrap();
                assert!(n > 0, "unexpected EOF reading plaintext DATA");
                received.extend_from_slice(&chunk[..n]);
            }
            w.write_all(b"250 2.0.0 Queued\r\n").await.unwrap();
            w.flush().await.unwrap();

            let n = r.read(&mut chunk).await.unwrap();
            assert_eq!(&chunk[..n], b"QUIT\r\n");
            w.write_all(b"221 2.0.0 Bye\r\n").await.unwrap();
            w.flush().await.unwrap();
            shutdown.finish(w).await;
            received
        });

        let mut c2 = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr_2).await.unwrap(),
            )
            .await
            .unwrap();
        let _ = c2.read(&mut buf).await.unwrap();
        c2.write_all(b"MAIL FROM:<alice@gmail.com>\r\n")
            .await
            .unwrap();
        c2.flush().await.unwrap();
        c2.write_all(b"RCPT TO:<plain@elektrine.com>\r\n")
            .await
            .unwrap();
        c2.flush().await.unwrap();
        c2.write_all(b"DATA\r\n").await.unwrap();
        c2.flush().await.unwrap();
        let n = c2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"354 Go\r\n");
        c2.write_all(expected_email.as_bytes()).await.unwrap();
        c2.flush().await.unwrap();
        let n = c2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"250 2.0.0 Queued\r\n");
        c2.write_all(b"QUIT\r\n").await.unwrap();
        c2.flush().await.unwrap();
        let n = c2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"221 2.0.0 Bye\r\n");

        let received = mx1_deliver.await.unwrap();
        assert_eq!(received.as_slice(), expected_email.as_bytes());

        // --- Case B: Encrypted PQ recipient downgrade MUST be refused by mx-2 ---
        let smtp_listener_3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr_3 = smtp_listener_3.local_addr().unwrap();
        let ck_c = Arc::clone(&certified_key);
        let peer_c = peer_addr.clone();
        let hmac_c = hmac_key.clone();

        let mx1_downgrade = tokio::spawn(async move {
            let (sock, _) = smtp_listener_3.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                sock,
                SplitMxServerIdentity::Local(ck_c),
                &peer_c,
                &hmac_c,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls.write_server_app(b"220 mx\r\n").await.unwrap();
            let _ = tls.read_envelope_app().await.unwrap().unwrap();
            let _ = tls.read_envelope_app().await.unwrap().unwrap();
            let _ = tls.read_envelope_app().await.unwrap().unwrap();
            let (mut tls, err) = match tls.into_plaintext_fallback().await {
                Ok(_) => panic!("mx-2 must refuse OpenPlaintextFallback for PQ recipient"),
                Err(pair) => pair,
            };
            assert!(!err.is_empty());
            tls.write_server_app(b"451 4.3.0 Temporary processing error\r\n")
                .await
                .unwrap();
            tls.close().await;
        });

        let mut c3 = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr_3).await.unwrap(),
            )
            .await
            .unwrap();
        let _ = c3.read(&mut buf).await.unwrap();
        c3.write_all(b"MAIL FROM:<alice@gmail.com>\r\n")
            .await
            .unwrap();
        c3.flush().await.unwrap();
        c3.write_all(b"RCPT TO:<pq@elektrine.com>\r\n")
            .await
            .unwrap();
        c3.flush().await.unwrap();
        c3.write_all(b"DATA\r\n").await.unwrap();
        c3.flush().await.unwrap();
        let n = c3.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"451 4.3.0 Temporary processing error\r\n");
        mx1_downgrade.await.unwrap();

        srv_handle.abort();
    }

    #[tokio::test]
    async fn split_mx_sealed_records_delivers_256kib_email_without_body_gc() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let hmac_key = b"split-mx-sealed-records-e2e-key!".to_vec();

        let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap().to_string();
        let peer_srv = Arc::new(SplitMxPeerServer::new(hmac_key.clone()).with_require_kt(false));
        let srv_handle = tokio::spawn(async move {
            let _ = peer_srv.serve(peer_listener).await;
        });

        let mat = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&mat.priv_key).unwrap();
        let certified_key = Arc::new(CertifiedKey::new(mat.certs, signing_key));
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(certified_key.cert[0].clone()).unwrap();
        let client_cfg = Arc::new(
            ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(client_cfg);

        let epoch = KeyEpoch::new(1).unwrap();
        let recipient_kp = IndependentEpochKeypair::generate(epoch).unwrap();
        let x25519_pub = *recipient_kp.secret_bundle().x25519_public_key();
        let mlkem768_ek = *recipient_kp.secret_bundle().mlkem768_encapsulation_key();

        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();

        // Build a 256 KiB email (2x larger than the 128 KiB Yao GC cap) with dot-stuffing.
        let mut expected_email = b"From: alice@gmail.com\r\nTo: bob@elektrine.com\r\nSubject: Large Attachment\r\n\r\n.Dot line\r\n".to_vec();
        expected_email.extend(vec![b'Z'; 256 * 1024]);
        let mut wire_data = b"From: alice@gmail.com\r\nTo: bob@elektrine.com\r\nSubject: Large Attachment\r\n\r\n..Dot line\r\n".to_vec();
        wire_data.extend(vec![b'Z'; 256 * 1024]);
        wire_data.extend_from_slice(b"\r\n.\r\n");

        let wire_for_client = wire_data.clone();
        let mx1_task = tokio::spawn(async move {
            let (sock, _) = smtp_listener.accept().await.unwrap();
            let SplitTlsAcceptOutcome::Accepted(mut tls) = accept_split_mx_tls13(
                sock,
                SplitMxServerIdentity::Local(certified_key),
                &peer_addr,
                &hmac_key,
            )
            .await
            .unwrap() else {
                panic!("expected 2PC-TLS 1.3");
            };
            tls.write_server_app(b"220 mx\r\n").await.unwrap();
            let _ = tls.read_envelope_app().await.unwrap().unwrap();
            let _ = tls.read_envelope_app().await.unwrap().unwrap();
            let _ = tls.read_envelope_app().await.unwrap().unwrap();
            let (sealed_a, sealed_b) = tls
                .enter_sealed_record_data_with_kt(1, &x25519_pub, &mlkem768_ek, None)
                .await
                .unwrap();
            tls.write_server_app(b"354 Go\r\n").await.unwrap();
            let out = tls
                .read_sealed_records_to_eod(crate::split_mx::DEFAULT_SPLIT_MX_SEALED_RECORD_MAX_BYTES)
                .await
                .unwrap();
            tls.write_server_app(b"250 2.0.0 Queued\r\n").await.unwrap();
            tls.close().await;
            (sealed_a, sealed_b, out)
        });

        let mut client = connector
            .connect(
                ServerName::try_from("mx.elektrine.com").unwrap(),
                TcpStream::connect(smtp_addr).await.unwrap(),
            )
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let _ = client.read(&mut buf).await.unwrap();
        client
            .write_all(b"MAIL FROM:<alice@gmail.com> SIZE=262500\r\n")
            .await
            .unwrap();
        client.flush().await.unwrap();
        client
            .write_all(b"RCPT TO:<bob@elektrine.com>\r\n")
            .await
            .unwrap();
        client.flush().await.unwrap();
        client.write_all(b"DATA\r\n").await.unwrap();
        client.flush().await.unwrap();
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"354 Go\r\n");

        client.write_all(&wire_for_client).await.unwrap();
        client.flush().await.unwrap();
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"250 2.0.0 Queued\r\n");

        let (sealed_a, sealed_b, out) = mx1_task.await.unwrap();
        assert!(out.records.len() >= 16, "expected >=16 raw TLS 1.3 records");

        // Recipient unseals key_a and key_b and decrypts every raw TLS 1.3 record natively!
        let blob_a = BASE64
            .decode(sealed_a["blob"].as_str().unwrap().as_bytes())
            .unwrap();
        let blob_b = BASE64
            .decode(sealed_b["blob"].as_str().unwrap().as_bytes())
            .unwrap();
        let pt_a = unseal_mailbox_hybrid_v4(
            recipient_kp.secret_bundle(),
            &blob_a,
            elektrine_core::SPLIT_MX_KEY_SHARE_A_KIND,
        )
        .unwrap();
        let pt_b = unseal_mailbox_hybrid_v4(
            recipient_kp.secret_bundle(),
            &blob_b,
            elektrine_core::SPLIT_MX_KEY_SHARE_B_KIND,
        )
        .unwrap();
        let json_a: JsonValue = serde_json::from_slice(&pt_a).unwrap();
        let json_b: JsonValue = serde_json::from_slice(&pt_b).unwrap();
        let share_a = BASE64
            .decode(json_a["key_share_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let share_b = BASE64
            .decode(json_b["key_share_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let mut full_key = [0u8; 16];
        for i in 0..16 {
            full_key[i] = share_a[i] ^ share_b[i];
        }

        let cipher = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &full_key).unwrap());
        let mut smtp_stream = Vec::new();
        for (idx, rec) in out.records.iter().enumerate() {
            let aad = BASE64.decode(rec.aad_b64.as_bytes()).unwrap();
            let mut body = BASE64.decode(rec.body_b64.as_bytes()).unwrap();
            let nonce = compute_record_nonce(&out.client_app_iv, out.start_seq + idx as u64);
            let plain = cipher
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&aad[..]),
                    &mut body,
                )
                .unwrap();
            let mut end = plain.len();
            while end > 0 && plain[end - 1] == 0 {
                end -= 1;
            }
            assert_eq!(plain[end - 1], 0x17);
            smtp_stream.extend_from_slice(&plain[..end - 1]);
        }
        let recovered = elektrine_core::unstuff_smtp_data_stream(&smtp_stream).unwrap();
        assert_eq!(recovered, expected_email);

        srv_handle.abort();
    }
}
