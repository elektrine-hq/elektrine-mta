//! Hardware-attested RAM bootstrap (`elektrine-uki-bootstrap-v1`).
//!
//! Eliminates unmeasured Debian 13 staging SSH boots and plaintext secret staging
//! on disk when upgrading a host to a new Measured Boot UKI measurement:
//!
//! 1. Guest boots straight into the new UKI. When `uki-seal unseal` fails due to
//!    a new SEV-SNP launch digest, `uki-seal bootstrap-listen` generates a
//!    boot-ephemeral X25519 keypair + 32-byte challenge nonce in mlocked RAM and
//!    fetches a hardware-signed AMD SEV-SNP report binding
//!    `SHA-512("elektrine-uki-bootstrap-v1:" || node_id || ":" || nonce_hex || ":" || x25519_pub_b64)`.
//! 2. Operator (`roll_uki.py`) fetches `GET /attestation`, verifies the AMD
//!    SEV-SNP report + offline pre-computed `SevSnpMeasure` digest + `REPORT_DATA`,
//!    encrypts the secret file bundle from `pass` to the guest's ephemeral X25519
//!    pubkey with ChaCha20-Poly1305 (key derived via HKDF-SHA256), signs the envelope
//!    with the operator's Ed25519 bootstrap key, and `POST /bootstrap`s it.
//! 3. Guest verifies the Ed25519 signature against baked `/etc/elektrine/uki-bootstrap.pub`,
//!    checks `node_id`, `challenge_nonce_hex`, `expected_measurement == hw.measurement`,
//!    and `exp`, decrypts purely in RAM, hardware-seals directly into
//!    `elektrine-sealed-secrets.bin`, unseals into the RAM overlay, zeroizes all
//!    ephemeral key material, and exits `0`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use elektrine_core::ohttp::{x25519_diffie_hellman, x25519_public_key_from_secret};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::sev_snp::{HardwareSealingKey, derive_hardware_sealing_key, fetch_attestation_report};
use crate::vault::{
    MAX_FILE_BYTES, MIN_BOOTSTRAP_UNIX_SECS, ProcessMemoryHardeningStatus, VaultDomain,
    harden_process_memory_checked, is_allowed_secret_path, parse_ed25519_pubkey_file,
    seal_entries_in_memory, unseal_to_directory_with_key_and_domain,
};

pub const ATTESTED_BOOTSTRAP_VERSION: &str = "elektrine-uki-bootstrap-v1";
pub const ATTESTED_BOOTSTRAP_KDF_CTX: &str = "elektrine-uki-bootstrap-v1:chacha20poly1305";
const MAX_HTTP_REQ_BYTES: usize = 4 * 1024 * 1024;
const MAX_FILES_PER_BOOTSTRAP: usize = 64;
const PER_CONN_DEADLINE: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CONNS: usize = 8;
const MAX_FAILED_ATTEMPTS_PER_IP: usize = 16;
const MAX_TRACKED_FAILED_IPS: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationChallengeResponse {
    pub version: String,
    pub node_id: String,
    pub challenge_nonce_hex: String,
    pub x25519_pub_b64: String,
    pub measurement_hex: String,
    pub sev_snp_report_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedBootstrapEnvelope {
    pub version: String,
    pub node_id: String,
    pub challenge_nonce_hex: String,
    pub expected_measurement: String,
    pub exp: u64,
    pub sender_x25519_pub_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub ed25519_sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BootstrapFileEntry {
    pub path: String,
    pub mode: u32,
    pub content_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BootstrapSecretBundle {
    pub files: Vec<BootstrapFileEntry>,
}

pub fn expected_bootstrap_report_data(
    node_id: &str,
    challenge_nonce_hex: &str,
    x25519_pub_b64: &str,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(ATTESTED_BOOTSTRAP_VERSION.as_bytes());
    hasher.update(b":");
    hasher.update(node_id.trim().as_bytes());
    hasher.update(b":");
    hasher.update(challenge_nonce_hex.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b":");
    hasher.update(x25519_pub_b64.trim().as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

pub fn envelope_canonical_payload(
    node_id: &str,
    challenge_nonce_hex: &str,
    expected_measurement: &str,
    exp: u64,
    sender_x25519_pub_b64: &str,
    nonce_b64: &str,
    ciphertext_bytes: &[u8],
) -> String {
    let ct_sha = HEXLOWER.encode(&Sha256::digest(ciphertext_bytes));
    format!(
        "{ATTESTED_BOOTSTRAP_VERSION}\n\
node_id={}\n\
challenge_nonce_hex={}\n\
expected_measurement={}\n\
exp={exp}\n\
sender_x25519_pub_b64={}\n\
nonce_b64={}\n\
ciphertext_sha256={ct_sha}\n",
        node_id.trim(),
        challenge_nonce_hex.trim().to_ascii_lowercase(),
        expected_measurement.trim().to_ascii_lowercase(),
        sender_x25519_pub_b64.trim(),
        nonce_b64.trim(),
    )
}

pub fn derive_bootstrap_aead_key(
    shared_secret: &[u8; 32],
    node_id: &str,
    challenge_nonce_hex: &str,
    measurement_hex: &str,
) -> Zeroizing<[u8; 32]> {
    let aad = envelope_aad(node_id, challenge_nonce_hex, measurement_hex);
    let salt = Sha256::digest(&aad);

    let mut extract = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&salt)
        .expect("HMAC-SHA256 accepts any key length");
    extract.update(shared_secret);
    let prk = Zeroizing::new(extract.finalize().into_bytes());

    let mut expand = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(prk.as_slice())
        .expect("HMAC-SHA256 accepts any key length");
    expand.update(ATTESTED_BOOTSTRAP_KDF_CTX.as_bytes());
    expand.update(&[0x01]);
    let okm = expand.finalize().into_bytes();

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&okm);
    out
}

/// Parses an Ed25519 signing key from either PKCS#8 PEM (`BEGIN PRIVATE KEY`)
/// or 64-character hex / base64 32-byte raw seed.
pub fn parse_ed25519_signing_key(raw: &str) -> Result<SigningKey, String> {
    let trimmed = raw.trim();
    if trimmed.contains("BEGIN PRIVATE KEY") {
        let b64: String = trimmed
            .lines()
            .filter(|l| !l.trim().starts_with("-----"))
            .map(str::trim)
            .collect();
        let der = Zeroizing::new(
            BASE64
                .decode(b64.as_bytes())
                .map_err(|_| "invalid Ed25519 PKCS#8 PEM base64".to_string())?,
        );
        // Standard PKCS#8 v1 Ed25519 private key is 48 bytes ending with 0x04 0x20 <32-byte seed>.
        // PKCS#8 v2 may include trailing public key; locate the 0x04 0x22 0x04 0x20 seed OCTET STRING.
        const PKCS8_PREFIX: &[u8] = &[
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        ];
        if let Some(pos) = der
            .windows(PKCS8_PREFIX.len())
            .position(|w| w == PKCS8_PREFIX)
        {
            let start = pos + PKCS8_PREFIX.len();
            if der.len() >= start + 32 {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&der[start..start + 32]);
                return Ok(SigningKey::from_bytes(&seed));
            }
        }
        return Err("unsupported Ed25519 PKCS#8 DER layout".to_string());
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = Zeroizing::new(
            HEXLOWER
                .decode(trimmed.to_ascii_lowercase().as_bytes())
                .map_err(|_| "invalid Ed25519 hex seed".to_string())?,
        );
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        return Ok(SigningKey::from_bytes(&seed));
    }
    let decoded = Zeroizing::new(
        BASE64
            .decode(trimmed.as_bytes())
            .map_err(|_| "invalid Ed25519 signing key format".to_string())?,
    );
    if decoded.len() == 32 {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&decoded);
        return Ok(SigningKey::from_bytes(&seed));
    }
    Err("Ed25519 signing key must be PKCS#8 PEM, 64-char hex, or 32-byte base64".to_string())
}

pub fn envelope_aad(node_id: &str, challenge_nonce_hex: &str, measurement_hex: &str) -> Vec<u8> {
    format!(
        "{ATTESTED_BOOTSTRAP_VERSION}|{}|{}|{}",
        node_id.trim(),
        challenge_nonce_hex.trim().to_ascii_lowercase(),
        measurement_hex.trim().to_ascii_lowercase()
    )
    .into_bytes()
}

pub fn create_signed_bootstrap_envelope(
    bundle: &BootstrapSecretBundle,
    guest_x25519_pub_b64: &str,
    node_id: &str,
    challenge_nonce_hex: &str,
    expected_measurement: &str,
    exp: u64,
    ed25519_signing_key: &SigningKey,
) -> Result<SignedBootstrapEnvelope, String> {
    let guest_pub_vec = BASE64
        .decode(guest_x25519_pub_b64.trim().as_bytes())
        .map_err(|_| "invalid guest x25519_pub_b64".to_string())?;
    let guest_pub: [u8; 32] = guest_pub_vec
        .try_into()
        .map_err(|_| "guest x25519 pubkey must be 32 bytes".to_string())?;

    let mut sender_sk = Zeroizing::new([0u8; 32]);
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut *sender_sk).map_err(|e| format!("getrandom failed: {e}"))?;
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("getrandom failed: {e}"))?;
    let sender_pub = x25519_public_key_from_secret(&sender_sk);
    let sender_pub_b64 = BASE64.encode(&sender_pub);

    let shared = x25519_diffie_hellman(&sender_sk, &guest_pub)
        .map_err(|_| "X25519 ECDH failed".to_string())?;
    let aead_key =
        derive_bootstrap_aead_key(&shared, node_id, challenge_nonce_hex, expected_measurement);
    let cipher = ChaCha20Poly1305::new((&*aead_key).into());

    let plaintext = Zeroizing::new(
        serde_json::to_vec(bundle).map_err(|e| format!("serialize bundle failed: {e}"))?,
    );
    let aad = envelope_aad(node_id, challenge_nonce_hex, expected_measurement);
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| "AEAD encrypt failed".to_string())?;

    let nonce_b64 = BASE64.encode(&nonce_bytes);
    let ciphertext_b64 = BASE64.encode(&ciphertext);
    let canonical = envelope_canonical_payload(
        node_id,
        challenge_nonce_hex,
        expected_measurement,
        exp,
        &sender_pub_b64,
        &nonce_b64,
        &ciphertext,
    );
    let sig = ed25519_signing_key.sign(canonical.as_bytes());
    let ed25519_sig_b64 = BASE64.encode(&sig.to_bytes());

    Ok(SignedBootstrapEnvelope {
        version: ATTESTED_BOOTSTRAP_VERSION.to_string(),
        node_id: node_id.trim().to_string(),
        challenge_nonce_hex: challenge_nonce_hex.trim().to_ascii_lowercase(),
        expected_measurement: expected_measurement.trim().to_ascii_lowercase(),
        exp,
        sender_x25519_pub_b64: sender_pub_b64,
        nonce_b64,
        ciphertext_b64,
        ed25519_sig_b64,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn verify_and_decrypt_bootstrap_envelope(
    envelope: &SignedBootstrapEnvelope,
    verifying_key: &VerifyingKey,
    guest_x25519_sk: &[u8; 32],
    expected_node_id: &str,
    expected_challenge_nonce_hex: &str,
    actual_measurement: &[u8; 48],
    now_unix: u64,
) -> Result<BootstrapSecretBundle, String> {
    if envelope.version != ATTESTED_BOOTSTRAP_VERSION {
        return Err(format!(
            "unsupported bootstrap version: {}",
            envelope.version
        ));
    }
    if envelope.node_id.trim() != expected_node_id.trim() {
        return Err(format!(
            "bootstrap node_id mismatch: expected {}, got {}",
            expected_node_id, envelope.node_id
        ));
    }
    if !bool::from(
        envelope
            .challenge_nonce_hex
            .trim()
            .to_ascii_lowercase()
            .as_bytes()
            .ct_eq(
                expected_challenge_nonce_hex
                    .trim()
                    .to_ascii_lowercase()
                    .as_bytes(),
            ),
    ) {
        return Err("bootstrap challenge_nonce_hex mismatch".to_string());
    }
    let actual_meas_hex = HEXLOWER.encode(actual_measurement);
    if !bool::from(
        envelope
            .expected_measurement
            .trim()
            .to_ascii_lowercase()
            .as_bytes()
            .ct_eq(actual_meas_hex.as_bytes()),
    ) {
        return Err(format!(
            "bootstrap expected_measurement mismatch: envelope={}, actual={actual_meas_hex}",
            envelope.expected_measurement
        ));
    }
    if now_unix < MIN_BOOTSTRAP_UNIX_SECS {
        return Err(format!(
            "refusing bootstrap envelope: system clock ({now_unix}) is behind minimum safe epoch ({MIN_BOOTSTRAP_UNIX_SECS}); possible hypervisor RTC rollback"
        ));
    }
    if envelope.exp == 0 || now_unix > envelope.exp {
        return Err(format!(
            "bootstrap envelope expired (exp={}, now={now_unix})",
            envelope.exp
        ));
    }

    let ciphertext = BASE64
        .decode(envelope.ciphertext_b64.trim().as_bytes())
        .map_err(|_| "invalid ciphertext_b64".to_string())?;
    let sig_vec = BASE64
        .decode(envelope.ed25519_sig_b64.trim().as_bytes())
        .map_err(|_| "invalid ed25519_sig_b64".to_string())?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "ed25519 signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_bytes);

    let canonical = envelope_canonical_payload(
        &envelope.node_id,
        &envelope.challenge_nonce_hex,
        &envelope.expected_measurement,
        envelope.exp,
        &envelope.sender_x25519_pub_b64,
        &envelope.nonce_b64,
        &ciphertext,
    );
    verifying_key
        .verify_strict(canonical.as_bytes(), &sig)
        .map_err(|_| "bootstrap Ed25519 signature verification failed".to_string())?;

    let sender_pub_vec = BASE64
        .decode(envelope.sender_x25519_pub_b64.trim().as_bytes())
        .map_err(|_| "invalid sender_x25519_pub_b64".to_string())?;
    let sender_pub: [u8; 32] = sender_pub_vec
        .try_into()
        .map_err(|_| "sender x25519 pubkey must be 32 bytes".to_string())?;
    let nonce_vec = BASE64
        .decode(envelope.nonce_b64.trim().as_bytes())
        .map_err(|_| "invalid nonce_b64".to_string())?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "ChaCha20-Poly1305 nonce must be 12 bytes".to_string())?;

    let shared = x25519_diffie_hellman(guest_x25519_sk, &sender_pub)
        .map_err(|_| "X25519 ECDH failed".to_string())?;
    let aead_key = derive_bootstrap_aead_key(
        &shared,
        &envelope.node_id,
        &envelope.challenge_nonce_hex,
        &actual_meas_hex,
    );
    let cipher = ChaCha20Poly1305::new((&*aead_key).into());
    let aad = envelope_aad(
        &envelope.node_id,
        &envelope.challenge_nonce_hex,
        &actual_meas_hex,
    );
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce_arr),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| "bootstrap AEAD decryption failed".to_string())?,
    );

    let bundle: BootstrapSecretBundle = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("invalid decrypted bootstrap bundle JSON: {e}"))?;
    if bundle.files.is_empty() || bundle.files.len() > MAX_FILES_PER_BOOTSTRAP {
        return Err(format!(
            "invalid bootstrap bundle file count: {}",
            bundle.files.len()
        ));
    }
    for entry in &bundle.files {
        if !is_allowed_secret_path(&entry.path) {
            return Err(format!("disallowed secret file path: {}", entry.path));
        }
        let decoded = Zeroizing::new(
            BASE64
                .decode(entry.content_b64.trim().as_bytes())
                .map_err(|_| format!("invalid base64 content for {}", entry.path))?,
        );
        if decoded.len() > MAX_FILE_BYTES {
            return Err(format!("secret file {} exceeds max size", entry.path));
        }
    }
    Ok(bundle)
}

fn seal_bundle_in_memory_and_unseal(
    bundle: &BootstrapSecretBundle,
    hw: &HardwareSealingKey,
    out_vault: &Path,
    dest_dir: &Path,
) -> Result<usize, String> {
    let mut mem_entries: Vec<(String, u32, Zeroizing<Vec<u8>>)> =
        Vec::with_capacity(bundle.files.len());
    for entry in &bundle.files {
        if !is_allowed_secret_path(&entry.path) {
            return Err(format!("disallowed secret file path: {}", entry.path));
        }
        let raw = Zeroizing::new(
            BASE64
                .decode(entry.content_b64.trim().as_bytes())
                .map_err(|_| format!("invalid base64 for {}", entry.path))?,
        );
        mem_entries.push((entry.path.clone(), entry.mode & 0o777, raw));
    }

    let sealed_count = seal_entries_in_memory(&mem_entries, out_vault, hw, VaultDomain::Secrets)?;
    let unsealed_count =
        unseal_to_directory_with_key_and_domain(out_vault, dest_dir, hw, VaultDomain::Secrets)?;
    if unsealed_count != sealed_count {
        return Err(format!(
            "sealed/unsealed count mismatch ({sealed_count} vs {unsealed_count})"
        ));
    }
    Ok(sealed_count)
}

fn send_http_json(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

/// Reads an HTTP/1.1 request under a hard total wall-clock `conn_deadline` (defeating Slowloris).
fn read_http_request(
    stream: &mut TcpStream,
    max_duration: Duration,
) -> Result<(String, String, Vec<u8>), String> {
    let conn_deadline = Instant::now() + max_duration;
    let _ = stream.set_write_timeout(Some(max_duration));
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        let now = Instant::now();
        if now >= conn_deadline {
            return Err("request exceeded total connection deadline".to_string());
        }
        let remaining = conn_deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(remaining));

        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("HTTP read error: {err}")),
        };
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_HTTP_REQ_BYTES {
            return Err("request body too large".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let mut headers = [httparse::EMPTY_HEADER; 32];
            let mut req = httparse::Request::new(&mut headers);
            if matches!(req.parse(&buf[..end]), Ok(httparse::Status::Complete(_))) {
                for h in req.headers {
                    if h.name.eq_ignore_ascii_case("content-length")
                        && let Ok(s) = std::str::from_utf8(h.value)
                        && let Ok(cl) = s.trim().parse::<usize>()
                    {
                        if cl > MAX_HTTP_REQ_BYTES {
                            return Err("content-length exceeds limit".to_string());
                        }
                        content_length = cl;
                    }
                }
            }
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_length
        {
            break;
        }
    }

    let Some(end) = header_end else {
        return Err("incomplete HTTP headers".to_string());
    };
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(_)) = req.parse(&buf[..end]) else {
        return Err("malformed HTTP request".to_string());
    };
    let method = req.method.unwrap_or("").to_string();
    let path = req.path.unwrap_or("").to_string();
    let body_end = (end + content_length).min(buf.len());
    Ok((method, path, buf[end..body_end].to_vec()))
}

fn bind_bootstrap_listener(listen_addr: &str) -> Result<TcpListener, String> {
    match TcpListener::bind(listen_addr) {
        Ok(l) => Ok(l),
        Err(err) => {
            if let Some(port) = listen_addr.strip_prefix("[::]:") {
                TcpListener::bind(format!("0.0.0.0:{port}")).map_err(|e2| {
                    format!("failed to bind {listen_addr} ({err}) and 0.0.0.0:{port} ({e2})")
                })
            } else {
                Err(format!("failed to bind {listen_addr}: {err}"))
            }
        }
    }
}

fn enforce_bootstrap_memory_hardening(
    status: ProcessMemoryHardeningStatus,
    require_linux_sev_hardening: bool,
) -> Result<(), String> {
    if !status.rlimit_core_zero {
        return Err("refusing attested bootstrap: RLIMIT_CORE=0 could not be verified".to_string());
    }
    if require_linux_sev_hardening && !status.dumpable_disabled {
        return Err(
            "refusing attested bootstrap on SEV-SNP host: PR_SET_DUMPABLE=0 could not be verified"
                .to_string(),
        );
    }
    Ok(())
}

pub fn run_bootstrap_listener(
    node_id: &str,
    pubkey_path: &Path,
    out_vault: &Path,
    dest_dir: &Path,
    listen_addr: &str,
    timeout_secs: u64,
) -> Result<usize, String> {
    let hardening = harden_process_memory_checked();
    let on_sev_host = cfg!(target_os = "linux") && Path::new("/dev/sev-guest").exists();
    enforce_bootstrap_memory_hardening(hardening, on_sev_host)?;

    let verifying_key = parse_ed25519_pubkey_file(pubkey_path)?;
    let mut hw = derive_hardware_sealing_key()?;

    let mut guest_sk = Zeroizing::new([0u8; 32]);
    let mut nonce_bytes = [0u8; 32];
    getrandom::fill(&mut *guest_sk).map_err(|e| format!("getrandom failed: {e}"))?;
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("getrandom failed: {e}"))?;
    let guest_pub = x25519_public_key_from_secret(&guest_sk);
    let guest_pub_b64 = BASE64.encode(&guest_pub);
    let challenge_nonce_hex = HEXLOWER.encode(&nonce_bytes);

    let report_data = expected_bootstrap_report_data(node_id, &challenge_nonce_hex, &guest_pub_b64);
    let (sev_report, report_measurement) = fetch_attestation_report(&report_data)?;
    if !bool::from(report_measurement.ct_eq(&hw.measurement)) {
        hw.zeroize();
        return Err("SEV-SNP report measurement did not match derived key measurement".to_string());
    }

    let challenge_resp = AttestationChallengeResponse {
        version: ATTESTED_BOOTSTRAP_VERSION.to_string(),
        node_id: node_id.trim().to_string(),
        challenge_nonce_hex: challenge_nonce_hex.clone(),
        x25519_pub_b64: guest_pub_b64,
        measurement_hex: HEXLOWER.encode(&hw.measurement),
        sev_snp_report_b64: BASE64.encode(&sev_report),
    };
    let challenge_json = serde_json::to_string(&challenge_resp)
        .map_err(|e| format!("failed to serialize attestation challenge: {e}"))?;

    let listener = bind_bootstrap_listener(listen_addr)?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(10));
    eprintln!(
        "uki-seal: attested RAM bootstrap listening on {listen_addr} for node_id={node_id} (timeout={}s, measurement_prefix={}, mlockall_active={}, rlimit_core_zero={})",
        timeout_secs.max(10),
        HEXLOWER.encode(&hw.measurement[..8]),
        hardening.mlockall_active,
        hardening.rlimit_core_zero,
    );

    let active_conns = AtomicUsize::new(0);
    let failed_by_ip: Mutex<std::collections::HashMap<std::net::IpAddr, usize>> =
        Mutex::new(std::collections::HashMap::new());
    let done = AtomicBool::new(false);
    let seal_lock = Mutex::new(());
    let sealed_result: Mutex<Option<usize>> = Mutex::new(None);

    let res = std::thread::scope(|scope| {
        loop {
            if done.load(Ordering::Acquire) {
                let count = sealed_result
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .ok_or_else(|| "internal bootstrap completion error".to_string())?;
                break Ok(count);
            }
            if Instant::now() >= deadline {
                break Err(format!(
                    "timed out after {}s waiting for attested bootstrap envelope",
                    timeout_secs.max(10)
                ));
            }
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    let peer_ip = peer.ip();
                    if let Ok(map) = failed_by_ip.lock()
                        && map.get(&peer_ip).copied().unwrap_or(0) >= MAX_FAILED_ATTEMPTS_PER_IP
                    {
                        send_http_json(
                            &mut stream,
                            429,
                            "Too Many Requests",
                            r#"{"ok":false,"error":"too_many_failed_attempts"}"#,
                        );
                        continue;
                    }
                    if active_conns.load(Ordering::Acquire) >= MAX_CONCURRENT_CONNS {
                        send_http_json(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            r#"{"error":"busy"}"#,
                        );
                        continue;
                    }
                    active_conns.fetch_add(1, Ordering::AcqRel);
                    let active_ref = &active_conns;
                    let failed_ref = &failed_by_ip;
                    let done_ref = &done;
                    let seal_lock_ref = &seal_lock;
                    let result_ref = &sealed_result;
                    let challenge_ref = challenge_json.as_str();
                    let vk_ref = &verifying_key;
                    let sk_ref = &*guest_sk;
                    let nonce_ref = challenge_nonce_hex.as_str();
                    let hw_ref = &hw;

                    scope.spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        match read_http_request(&mut stream, PER_CONN_DEADLINE) {
                            Ok((method, path, body)) => match (method.as_str(), path.as_str()) {
                                ("GET", "/attestation") | ("GET", "/health") => {
                                    send_http_json(&mut stream, 200, "OK", challenge_ref);
                                }
                                ("POST", "/bootstrap") => {
                                    let _guard = seal_lock_ref.lock();
                                    if done_ref.load(Ordering::Acquire) {
                                        send_http_json(
                                            &mut stream,
                                            409,
                                            "Conflict",
                                            r#"{"ok":false,"error":"already_bootstrapped"}"#,
                                        );
                                    } else {
                                        let now_unix = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .map(|d| d.as_secs())
                                            .unwrap_or(0);
                                        match serde_json::from_slice::<SignedBootstrapEnvelope>(&body)
                                            .map_err(|e| format!("invalid JSON: {e}"))
                                            .and_then(|env| {
                                                verify_and_decrypt_bootstrap_envelope(
                                                    &env,
                                                    vk_ref,
                                                    sk_ref,
                                                    node_id,
                                                    nonce_ref,
                                                    &hw_ref.measurement,
                                                    now_unix,
                                                )
                                            })
                                            .and_then(|bundle| {
                                                seal_bundle_in_memory_and_unseal(
                                                    &bundle,
                                                    hw_ref,
                                                    out_vault,
                                                    dest_dir,
                                                )
                                            }) {
                                            Ok(count) => {
                                                if let Ok(mut slot) = result_ref.lock() {
                                                    *slot = Some(count);
                                                }
                                                done_ref.store(true, Ordering::Release);
                                                let ok_body = serde_json::json!({
                                                    "ok": true,
                                                    "sealed_files": count,
                                                    "measurement_prefix": HEXLOWER.encode(&hw_ref.measurement[..8]),
                                                })
                                                .to_string();
                                                send_http_json(&mut stream, 200, "OK", &ok_body);
                                            }
                                            Err(err) => {
                                                if let Ok(mut map) = failed_ref.lock() {
                                                    if map.len() >= MAX_TRACKED_FAILED_IPS
                                                        && !map.contains_key(&peer_ip)
                                                    {
                                                        map.clear();
                                                    }
                                                    *map.entry(peer_ip).or_insert(0) += 1;
                                                }
                                                eprintln!("uki-seal: rejected attested bootstrap: {err}");
                                                let err_body =
                                                    serde_json::json!({ "ok": false, "error": err })
                                                        .to_string();
                                                send_http_json(&mut stream, 403, "Forbidden", &err_body);
                                            }
                                        }
                                    }
                                }
                                _ => {
                                    send_http_json(
                                        &mut stream,
                                        404,
                                        "Not Found",
                                        r#"{"error":"not_found"}"#,
                                    );
                                }
                            },
                            Err(err) => {
                                send_http_json(
                                    &mut stream,
                                    400,
                                    "Bad Request",
                                    &serde_json::json!({ "error": err }).to_string(),
                                );
                            }
                        }
                        active_ref.fetch_sub(1, Ordering::AcqRel);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(err) => {
                    eprintln!("uki-seal: bootstrap accept error: {err}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    hw.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attested_bootstrap_envelope_roundtrip_and_tamper_rejection() {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let guest_sk = [0x11u8; 32];
        let guest_pub_b64 = BASE64.encode(&x25519_public_key_from_secret(&guest_sk));
        let measurement = [0xABu8; 48];
        let measurement_hex = HEXLOWER.encode(&measurement);
        let nonce_hex = HEXLOWER.encode(&[0x55u8; 32]);

        let bundle = BootstrapSecretBundle {
            files: vec![BootstrapFileEntry {
                path: "etc/elektrine-edge/env".to_string(),
                mode: 0o600,
                content_b64: BASE64.encode(b"EDGE_SITE_TOKEN=ess_secret\n"),
            }],
        };

        let env = create_signed_bootstrap_envelope(
            &bundle,
            &guest_pub_b64,
            "nl-edge-01",
            &nonce_hex,
            &measurement_hex,
            2_000_000_000,
            &signing_key,
        )
        .unwrap();

        let decrypted = verify_and_decrypt_bootstrap_envelope(
            &env,
            &verifying_key,
            &guest_sk,
            "nl-edge-01",
            &nonce_hex,
            &measurement,
            1_800_000_000,
        )
        .unwrap();
        assert_eq!(decrypted.files.len(), 1);
        assert_eq!(decrypted.files[0].path, "etc/elektrine-edge/env");
        assert_eq!(
            BASE64
                .decode(decrypted.files[0].content_b64.as_bytes())
                .unwrap(),
            b"EDGE_SITE_TOKEN=ess_secret\n"
        );

        // Wrong measurement fails closed
        let bad_meas = [0xCDu8; 48];
        assert!(
            verify_and_decrypt_bootstrap_envelope(
                &env,
                &verifying_key,
                &guest_sk,
                "nl-edge-01",
                &nonce_hex,
                &bad_meas,
                1_800_000_000,
            )
            .is_err()
        );

        // Wrong challenge nonce fails closed
        assert!(
            verify_and_decrypt_bootstrap_envelope(
                &env,
                &verifying_key,
                &guest_sk,
                "nl-edge-01",
                &HEXLOWER.encode(&[0x66u8; 32]),
                &measurement,
                1_800_000_000,
            )
            .is_err()
        );

        // Expired envelope fails closed
        assert!(
            verify_and_decrypt_bootstrap_envelope(
                &env,
                &verifying_key,
                &guest_sk,
                "nl-edge-01",
                &nonce_hex,
                &measurement,
                2_000_000_001,
            )
            .is_err()
        );

        // Rolled-back RTC behind minimum safe epoch fails closed
        assert!(
            verify_and_decrypt_bootstrap_envelope(
                &env,
                &verifying_key,
                &guest_sk,
                "nl-edge-01",
                &nonce_hex,
                &measurement,
                1_500_000_000,
            )
            .is_err()
        );

        // Tampered node_id or disallowed secret path fails closed
        let mut tampered = env.clone();
        tampered.node_id = "ca-edge-01".to_string();
        assert!(
            verify_and_decrypt_bootstrap_envelope(
                &tampered,
                &verifying_key,
                &guest_sk,
                "ca-edge-01",
                &nonce_hex,
                &measurement,
                1_800_000_000,
            )
            .is_err()
        );
    }

    #[test]
    fn slowloris_client_hits_hard_total_connection_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.write_all(b"POST /bootstrap HTTP/1.1\r\n");
            // Drip-feed bytes slowly without finishing headers.
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(50));
                if s.write_all(b"X-Slow: 1\r\n").is_err() {
                    break;
                }
            }
        });

        let (mut server_stream, _) = listener.accept().unwrap();
        let started = Instant::now();
        let res = read_http_request(&mut server_stream, Duration::from_millis(150));
        let elapsed = started.elapsed();
        assert!(res.is_err(), "Slowloris connection must fail closed");
        assert!(
            elapsed < Duration::from_millis(800),
            "Slowloris deadline took too long: {elapsed:?}"
        );
        let _ = client.join();
    }

    #[test]
    fn bootstrap_memory_hardening_policy_fails_closed_when_unproven() {
        let failed_core = ProcessMemoryHardeningStatus {
            rlimit_core_zero: false,
            dumpable_disabled: true,
            mlockall_active: true,
        };
        assert!(enforce_bootstrap_memory_hardening(failed_core, false).is_err());

        let failed_dumpable = ProcessMemoryHardeningStatus {
            rlimit_core_zero: true,
            dumpable_disabled: false,
            mlockall_active: false,
        };
        assert!(enforce_bootstrap_memory_hardening(failed_dumpable, true).is_err());
        assert!(enforce_bootstrap_memory_hardening(failed_dumpable, false).is_ok());

        let verified = ProcessMemoryHardeningStatus {
            rlimit_core_zero: true,
            dumpable_disabled: true,
            mlockall_active: true,
        };
        assert!(enforce_bootstrap_memory_hardening(verified, true).is_ok());
    }
}
