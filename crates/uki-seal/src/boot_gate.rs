//! Monarch-Gated Boot client for Measured Boot UKIs.
//!
//! 1. `run_boot_gate_unseal`: generates a RAM-only ephemeral Ed25519 boot identity
//!    keypair and ephemeral X25519 transport keypair, reads the real AMD SEV-SNP
//!    `MEASUREMENT` (48 bytes) and `CHIP_ID` (64 bytes, offset 416), submits an
//!    HMAC-SHA256 authenticated `POST /api/v1/boot-gate/unseal` with the single-use
//!    operator-signed Boot Ticket to Monarch quorum, opens the X25519-sealed Half 2,
//!    and persists Half 2 + ephemeral boot seed strictly in RAM (`/run/elektrine/`).
//! 2. `run_boot_gate_heartbeat`: reads the RAM-only ephemeral boot seed and posts
//!    a signed `POST /api/v1/boot-gate/heartbeat` to Monarch every 30 seconds so
//!    any unexpected reboot or RAM key swap triggers immediate quarantine.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use ed25519_dalek::{Signer, SigningKey};
use elektrine_core::{
    FROST_DKG_ENCRYPTED_SHARE_LEN, FROST_DKG_SHARE_NONCE_LEN, FrostDkgTransportKeypair,
    frost_dkg_open_share, hmac_sha256_slices, zeroize_with_fence,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::http_client::{http_request, validate_control_plane_url};
use crate::sev_snp::fetch_attestation_report;

/// AMD SEV-SNP ABI `ATTESTATION_REPORT.CHIP_ID` is 64 bytes at offset `0x1A0` (416).
pub const SEV_SNP_REPORT_CHIP_ID_OFFSET: usize = 416;
pub const SEV_SNP_REPORT_CHIP_ID_LEN: usize = 64;
const BOOT_GATE_HTTP_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Deserialize)]
pub struct BootTicketInput {
    pub nonce_hex: String,
    pub expires_at: u64,
    pub signature_hex: String,
}

pub fn extract_chip_id_from_sev_report(report_bytes: &[u8]) -> Result<[u8; 64], String> {
    if report_bytes.len() < SEV_SNP_REPORT_CHIP_ID_OFFSET + SEV_SNP_REPORT_CHIP_ID_LEN {
        return Err(format!(
            "SEV-SNP attestation report too short for CHIP_ID ({} bytes)",
            report_bytes.len()
        ));
    }
    let mut chip_id = [0u8; 64];
    chip_id.copy_from_slice(
        &report_bytes[SEV_SNP_REPORT_CHIP_ID_OFFSET
            ..SEV_SNP_REPORT_CHIP_ID_OFFSET + SEV_SNP_REPORT_CHIP_ID_LEN],
    );
    Ok(chip_id)
}

pub fn build_monarch_hmac_headers(
    api_key: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Vec<(String, String)>, String> {
    let ts = unix_now_secs().to_string();
    let mut nonce_raw = [0u8; 16];
    getrandom::fill(&mut nonce_raw).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let nonce = HEXLOWER.encode(&nonce_raw);
    let body_hash_hex = HEXLOWER.encode(&Sha256::digest(body));
    let canonical = format!("{method}\n{path}\n{ts}\n{nonce}\n{body_hash_hex}");
    let sig_bytes = hmac_sha256_slices(api_key.as_bytes(), &[canonical.as_bytes()]);
    let sig_hex = HEXLOWER.encode(&sig_bytes);
    Ok(vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("X-API-Key".to_string(), api_key.to_string()),
        ("X-Elektrine-Timestamp".to_string(), ts),
        ("X-Elektrine-Nonce".to_string(), nonce),
        (
            "X-Elektrine-Signature".to_string(),
            format!("sha256={sig_hex}"),
        ),
    ])
}

fn write_secret_file_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write through symlink {}",
            path.display()
        ));
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed to open {} for write: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("failed to sync {}: {e}", path.display()))?;
    Ok(())
}

fn decode_fixed_hex<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let bytes = HEXLOWER_PERMISSIVE
        .decode(raw.trim().as_bytes())
        .map_err(|_| "malformed hex".to_string())?;
    if bytes.len() != N {
        return Err(format!("expected {N} bytes, got {}", bytes.len()));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
pub fn run_boot_gate_unseal(
    node_id: &str,
    monarch_urls: &[String],
    api_key: &str,
    ticket_file: Option<&Path>,
    out_half_file: &Path,
    out_boot_key_file: &Path,
    min_quorum: usize,
    override_measurement_hex: Option<&str>,
    override_chip_id_hex: Option<&str>,
) -> Result<usize, String> {
    if monarch_urls.is_empty() {
        return Err("no Monarch boot-gate URLs configured".to_string());
    }
    let min_quorum = min_quorum.max(1);

    // Ephemeral RAM-only boot identity Ed25519 keypair + X25519 transport keypair.
    let mut boot_seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *boot_seed).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let boot_signing = SigningKey::from_bytes(&boot_seed);
    let boot_pubkey_hex = HEXLOWER.encode(boot_signing.verifying_key().as_bytes());

    let x25519_kp = FrostDkgTransportKeypair::generate()
        .map_err(|e| format!("failed to generate ephemeral X25519 keypair: {e}"))?;
    let x25519_pubkey_hex = HEXLOWER.encode(&x25519_kp.public_key_bytes());

    let (measurement_hex, chip_id_hex, sev_snp_report_b64) =
        match (override_measurement_hex, override_chip_id_hex) {
            (Some(m), Some(c)) => {
                let m_bytes = decode_fixed_hex::<48>(m)?;
                let c_bytes = decode_fixed_hex::<64>(c)?;
                (HEXLOWER.encode(&m_bytes), HEXLOWER.encode(&c_bytes), None)
            }
            _ => {
                let mut hasher = sha2::Sha512::new();
                use sha2::Digest as _;
                hasher.update(b"elektrine-boot-gate-v1\0");
                hasher.update(node_id.trim().as_bytes());
                hasher.update(b"\0");
                hasher.update(boot_pubkey_hex.as_bytes());
                hasher.update(b"\0");
                hasher.update(x25519_pubkey_hex.as_bytes());
                let digest = hasher.finalize();
                let mut report_data = [0u8; 64];
                report_data.copy_from_slice(&digest);
                let (report_bytes, meas) = fetch_attestation_report(&report_data)?;
                let chip_id = extract_chip_id_from_sev_report(&report_bytes)?;
                let report_b64 = data_encoding::BASE64.encode(&report_bytes);
                (
                    HEXLOWER.encode(&meas),
                    HEXLOWER.encode(&chip_id),
                    Some(report_b64),
                )
            }
        };

    let ticket: Option<BootTicketInput> = match ticket_file {
        Some(path) if path.exists() => {
            let meta = fs::symlink_metadata(path)
                .map_err(|e| format!("failed to stat ticket file {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing non-regular ticket file {}",
                    path.display()
                ));
            }
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed to read ticket file {}: {e}", path.display()))?;
            let parsed: BootTicketInput =
                serde_json::from_str(&raw).map_err(|e| format!("invalid boot ticket JSON: {e}"))?;
            Some(parsed)
        }
        _ => None,
    };

    let mut payload = json!({
        "node_id": node_id.trim(),
        "measurement_hex": measurement_hex,
        "chip_id_hex": chip_id_hex,
        "boot_pubkey_hex": boot_pubkey_hex,
        "x25519_pubkey_hex": x25519_pubkey_hex,
    });
    if let Ok(node_api_key) = std::env::var("MONARCH_BOOT_GATE_NODE_API_KEY") {
        let trimmed = Zeroizing::new(node_api_key.trim().to_string());
        if !trimmed.is_empty() {
            payload["node_api_key"] = json!(&*trimmed);
        }
    }
    if let Some(ref report_b64) = sev_snp_report_b64 {
        payload["sev_snp_report_b64"] = json!(report_b64);
        let read_optional_cert =
            |env_name: &str, default_path: &str, max_len: u64| -> Option<Vec<u8>> {
                let p = std::env::var(env_name)
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| default_path.to_string());
                let meta = fs::symlink_metadata(&p).ok()?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return None;
                }
                if meta.len() <= 64 || meta.len() > max_len {
                    return None;
                }
                fs::read(&p).ok()
            };
        if let Some(der) =
            read_optional_cert("SEV_SNP_VCEK_CERT_PATH", "/run/elektrine/vcek.der", 16_384)
        {
            payload["vcek_cert_der_b64"] = json!(data_encoding::BASE64.encode(&der));
        }
        if let Some(der) =
            read_optional_cert("SEV_SNP_ASK_CERT_PATH", "/run/elektrine/ask.der", 16_384)
        {
            payload["ask_cert_der_b64"] = json!(data_encoding::BASE64.encode(&der));
        }
        if let Some(der) =
            read_optional_cert("SEV_SNP_ARK_CERT_PATH", "/run/elektrine/ark.der", 16_384)
        {
            payload["ark_cert_der_b64"] = json!(data_encoding::BASE64.encode(&der));
        }
        if let Some(pem_bytes) = read_optional_cert(
            "SEV_SNP_CERT_CHAIN_PATH",
            "/run/elektrine/cert_chain.pem",
            32_768,
        ) && let Ok(pem_str) = String::from_utf8(pem_bytes)
        {
            payload["cert_chain_pem"] = json!(pem_str);
        }
    }
    if let Some(ref t) = ticket {
        payload["ticket"] = json!({
            "nonce_hex": t.nonce_hex,
            "expires_at": t.expires_at,
            "signature_hex": t.signature_hex,
        });
    }
    let mut body = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|e| format!("JSON encode error: {e}"))?,
    );

    let mut approved = 0usize;
    let mut recovered_half: Option<Zeroizing<[u8; 32]>> = None;
    let mut last_err = String::new();

    for raw_url in monarch_urls {
        let base = raw_url.trim().trim_end_matches('/');
        if base.is_empty() {
            continue;
        }
        let path = "/api/v1/boot-gate/unseal";
        let full_url = format!("{base}{path}");
        validate_control_plane_url(&full_url)?;
        let headers = build_monarch_hmac_headers(api_key, "POST", path, &body)?;
        let resp = match http_request("POST", &full_url, &headers, &body, BOOT_GATE_HTTP_TIMEOUT) {
            Ok(r) => r,
            Err(e) => {
                last_err = e;
                continue;
            }
        };

        if resp.status == 403 {
            let _ = fs::remove_file(out_half_file);
            let _ = fs::remove_file(out_boot_key_file);
            return Err(format!(
                "Monarch boot-gate quarantined/refused boot for {node_id} (HTTP 403)"
            ));
        }
        if resp.status != 200 {
            last_err = format!("Monarch {base} returned HTTP {}", resp.status);
            continue;
        }

        let resp_json: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| format!("invalid Monarch boot-gate JSON response: {e}"))?;
        let monarch_x_hex = resp_json["monarch_x25519_pubkey_hex"]
            .as_str()
            .ok_or_else(|| "missing monarch_x25519_pubkey_hex".to_string())?;
        let nonce_hex = resp_json["nonce_hex"]
            .as_str()
            .ok_or_else(|| "missing nonce_hex".to_string())?;
        let ct_hex = resp_json["sealed_unseal_half_hex"]
            .as_str()
            .ok_or_else(|| "missing sealed_unseal_half_hex".to_string())?;

        let monarch_x = decode_fixed_hex::<32>(monarch_x_hex)?;
        let nonce = decode_fixed_hex::<FROST_DKG_SHARE_NONCE_LEN>(nonce_hex)?;
        let ct = decode_fixed_hex::<FROST_DKG_ENCRYPTED_SHARE_LEN>(ct_hex)?;
        let opened = frost_dkg_open_share(
            &x25519_kp,
            &monarch_x,
            &format!("boot_gate:{}", node_id.trim()),
            0,
            1,
            &nonce,
            &ct,
        )
        .map_err(|e| format!("failed to open Monarch X25519-sealed unseal half: {e}"))?;

        if let Some(ref prev) = recovered_half {
            if **prev != *opened {
                let _ = fs::remove_file(out_half_file);
                let _ = fs::remove_file(out_boot_key_file);
                return Err("Monarch quorum returned conflicting unseal_half values".to_string());
            }
        } else {
            recovered_half = Some(opened);
        }
        approved += 1;
    }

    if let Some(path) = ticket_file {
        let _ = fs::remove_file(path);
    }

    if approved < min_quorum {
        let _ = fs::remove_file(out_half_file);
        let _ = fs::remove_file(out_boot_key_file);
        return Err(format!(
            "Monarch boot-gate quorum not met ({approved}/{min_quorum}): {last_err}"
        ));
    }

    zeroize_with_fence(&mut *body);
    let mut half = recovered_half.ok_or_else(|| "no unseal half recovered".to_string())?;
    write_secret_file_0600(out_half_file, &*half)?;
    write_secret_file_0600(out_boot_key_file, &*boot_seed)?;
    zeroize_with_fence(&mut *half);
    zeroize_with_fence(&mut *boot_seed);
    Ok(approved)
}

pub fn run_boot_gate_heartbeat(
    node_id: &str,
    monarch_urls: &[String],
    api_key: &str,
    boot_key_file: &Path,
) -> Result<usize, String> {
    let meta = fs::symlink_metadata(boot_key_file)
        .map_err(|e| format!("failed to stat boot key {}: {e}", boot_key_file.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular boot key file {}",
            boot_key_file.display()
        ));
    }
    let raw_seed = Zeroizing::new(
        fs::read(boot_key_file)
            .map_err(|e| format!("failed to read boot key {}: {e}", boot_key_file.display()))?,
    );
    if raw_seed.len() != 32 {
        return Err(format!(
            "invalid boot key length ({} bytes, expected 32)",
            raw_seed.len()
        ));
    }
    let mut seed_arr = Zeroizing::new([0u8; 32]);
    seed_arr.copy_from_slice(&raw_seed);
    let signing_key = SigningKey::from_bytes(&seed_arr);
    let boot_pubkey_hex = HEXLOWER.encode(signing_key.verifying_key().as_bytes());
    let now = unix_now_secs();
    let epoch_beacon = format!("epoch-{}", now / 60);
    let canonical = format!(
        "elektrine-boot-hb-v1:{}:{}:{}",
        node_id.trim(),
        now,
        epoch_beacon
    );
    let sig = signing_key.sign(canonical.as_bytes());
    zeroize_with_fence(&mut *seed_arr);

    let mut payload = json!({
        "node_id": node_id.trim(),
        "timestamp": now,
        "epoch_beacon": epoch_beacon,
        "boot_pubkey_hex": boot_pubkey_hex,
        "signature_hex": HEXLOWER.encode(&sig.to_bytes()),
    });
    if let Ok(node_api_key) = std::env::var("MONARCH_BOOT_GATE_NODE_API_KEY") {
        let trimmed = Zeroizing::new(node_api_key.trim().to_string());
        if !trimmed.is_empty() {
            payload["node_api_key"] = json!(&*trimmed);
        }
    }
    let mut body = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|e| format!("JSON encode error: {e}"))?,
    );

    let mut acks = 0usize;
    let mut last_err = String::new();
    for raw_url in monarch_urls {
        let base = raw_url.trim().trim_end_matches('/');
        if base.is_empty() {
            continue;
        }
        let path = "/api/v1/boot-gate/heartbeat";
        let full_url = format!("{base}{path}");
        validate_control_plane_url(&full_url)?;
        let headers = build_monarch_hmac_headers(api_key, "POST", path, &body)?;
        match http_request("POST", &full_url, &headers, &body, BOOT_GATE_HTTP_TIMEOUT) {
            Ok(resp) if resp.status == 200 => acks += 1,
            Ok(resp) if resp.status == 403 => {
                return Err(format!(
                    "Monarch {base} reports {node_id} is QUARANTINED (HTTP 403)"
                ));
            }
            Ok(resp) => last_err = format!("HTTP {} from {base}", resp.status),
            Err(e) => last_err = e,
        }
    }
    zeroize_with_fence(&mut *body);
    if acks == 0 {
        return Err(format!(
            "no Monarch node accepted boot-gate heartbeat: {last_err}"
        ));
    }
    Ok(acks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::frost_dkg_seal_share;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn boot_gate_unseal_and_heartbeat_loopback_roundtrip() {
        let half_secret = [0x5Au8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = std::thread::spawn(move || {
            fn read_full_http(stream: &mut std::net::TcpStream) -> (String, String) {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = stream.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..sep]).to_string();
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.eq_ignore_ascii_case("content-length") {
                                    v.trim().parse().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if raw.len() >= sep + 4 + cl {
                            let body =
                                String::from_utf8_lossy(&raw[sep + 4..sep + 4 + cl]).to_string();
                            return (head, body);
                        }
                    }
                }
                panic!("incomplete HTTP request");
            }

            // Request 1: /api/v1/boot-gate/unseal
            let (mut s1, _) = listener.accept().unwrap();
            let (_head1, body_str) = read_full_http(&mut s1);
            let req: serde_json::Value = serde_json::from_str(&body_str).unwrap();
            let enclave_x =
                decode_fixed_hex::<32>(req["x25519_pubkey_hex"].as_str().unwrap()).unwrap();
            let monarch_kp = FrostDkgTransportKeypair::generate().unwrap();
            let (nonce, ct) = frost_dkg_seal_share(
                &monarch_kp,
                &enclave_x,
                "boot_gate:nl-edge-01",
                0,
                1,
                &half_secret,
            )
            .unwrap();
            let resp_body = serde_json::to_string(&json!({
                "ok": true,
                "action": "unseal",
                "monarch_x25519_pubkey_hex": HEXLOWER.encode(&monarch_kp.public_key_bytes()),
                "nonce_hex": HEXLOWER.encode(&nonce),
                "sealed_unseal_half_hex": HEXLOWER.encode(&ct),
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            s1.write_all(resp.as_bytes()).unwrap();
            let _ = s1.shutdown(std::net::Shutdown::Both);

            // Request 2: /api/v1/boot-gate/heartbeat
            let (mut s2, _) = listener.accept().unwrap();
            let (head2, _body2) = read_full_http(&mut s2);
            assert!(head2.contains("POST /api/v1/boot-gate/heartbeat"));
            assert!(head2.contains("X-Elektrine-Signature: sha256="));
            let hb_body = r#"{"ok":true,"quarantined":false}"#;
            let hb_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                hb_body.len(),
                hb_body
            );
            s2.write_all(hb_resp.as_bytes()).unwrap();
            let _ = s2.shutdown(std::net::Shutdown::Both);
        });

        let dir = std::env::temp_dir().join(format!("uki-boot-gate-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let half_path = dir.join("half.bin");
        let key_path = dir.join("boot.key");
        let ticket_path = dir.join("ticket.json");
        fs::write(
            &ticket_path,
            serde_json::to_string(&json!({
                "nonce_hex": HEXLOWER.encode(&[0x11u8; 16]),
                "expires_at": unix_now_secs() + 300,
                "signature_hex": HEXLOWER.encode(&[0x22u8; 64]),
            }))
            .unwrap(),
        )
        .unwrap();

        let urls = vec![format!("http://{}", addr)];
        let approved = run_boot_gate_unseal(
            "nl-edge-01",
            &urls,
            "test-api-key",
            Some(&ticket_path),
            &half_path,
            &key_path,
            1,
            Some(&HEXLOWER.encode(&[0xAAu8; 48])),
            Some(&HEXLOWER.encode(&[0xBBu8; 64])),
        )
        .unwrap();
        assert_eq!(approved, 1);
        assert_eq!(fs::read(&half_path).unwrap(), half_secret);
        assert!(!ticket_path.exists());

        let acks = run_boot_gate_heartbeat("nl-edge-01", &urls, "test-api-key", &key_path).unwrap();
        assert_eq!(acks, 1);

        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
