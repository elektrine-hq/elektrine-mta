use std::collections::BTreeMap;
#[cfg(test)]
use std::env;
use std::fs;
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signer, SigningKey};
use elektrine_core::runtime_invariants::{RuntimeInvariants, collect_live_runtime_invariants};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub const OUTBOUND_ATTESTATION_VERSION: &str = "mta-outbound-attest-v1";
pub const SEND_RECEIPT_VERSION: &str = "mta-send-receipt-v1";
pub const OUTBOUND_SEV_SNP_REPORT_DATA_VERSION: &str = "v2";

pub struct OutboundAttestationIdentity {
    signing_seed: Arc<Zeroizing<[u8; 32]>>,
    public_key_b64: String,
    boot_id: String,
    hostname: String,
    role: String,
    seal_key_state: Arc<std::sync::RwLock<(Option<String>, Option<String>)>>,
}

impl Clone for OutboundAttestationIdentity {
    fn clone(&self) -> Self {
        Self {
            signing_seed: Arc::clone(&self.signing_seed),
            public_key_b64: self.public_key_b64.clone(),
            boot_id: self.boot_id.clone(),
            hostname: self.hostname.clone(),
            role: self.role.clone(),
            seal_key_state: Arc::clone(&self.seal_key_state),
        }
    }
}

impl OutboundAttestationIdentity {
    pub fn capture(hostname: String, role: Option<String>) -> Result<Self, io::Error> {
        Self::capture_with_seal_key(hostname, role, None)
    }

    pub fn capture_with_seal_key(
        hostname: String,
        role: Option<String>,
        seal_key_sha256: Option<String>,
    ) -> Result<Self, io::Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)
            .map_err(|_| io::Error::other("OS CSPRNG unavailable for outbound attestation key"))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key_b64 = BASE64.encode(signing_key.verifying_key().as_bytes());

        let normalized_host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let normalized_role = normalize_role(role.as_deref(), &normalized_host);
        let boot_id = read_boot_id()?;
        let normalized_seal_key = seal_key_sha256
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
        let user_data = match normalized_seal_key.as_deref() {
            Some(seal_digest) => sev_snp_report_user_data_v2(
                &public_key_b64,
                &normalized_host,
                &normalized_role,
                &boot_id,
                seal_digest,
            ),
            None => sev_snp_report_user_data(&public_key_b64),
        };
        let cached_sev_snp_report = capture_sev_snp_report(user_data);

        Ok(Self {
            signing_seed: Arc::new(seed),
            public_key_b64,
            boot_id,
            hostname: normalized_host,
            role: normalized_role,
            seal_key_state: Arc::new(std::sync::RwLock::new((
                normalized_seal_key,
                cached_sev_snp_report,
            ))),
        })
    }

    /// Updates the bound ephemeral `seal_key_sha256` after an hourly seal-key
    /// rotation and refreshes the SEV-SNP report (if running on SEV-SNP hardware).
    pub fn update_seal_key_sha256(&self, seal_key_sha256: String) {
        let normalized = seal_key_sha256.trim().to_ascii_lowercase();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return;
        }
        let user_data = sev_snp_report_user_data_v2(
            &self.public_key_b64,
            &self.hostname,
            &self.role,
            &self.boot_id,
            &normalized,
        );
        let refreshed_report = capture_sev_snp_report(user_data);
        if let Ok(mut guard) = self.seal_key_state.write() {
            guard.0 = Some(normalized);
            if refreshed_report.is_some() {
                guard.1 = refreshed_report;
            }
        }
    }

    pub fn seal_key_sha256(&self) -> Option<String> {
        self.seal_key_state
            .read()
            .ok()
            .and_then(|g| g.0.clone())
    }

    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub fn build_signed_attestation(&self) -> JsonValue {
        self.build_signed_attestation_with_invariants(collect_live_runtime_invariants())
    }

    pub fn build_signed_attestation_with_invariants(
        &self,
        runtime_invariants: RuntimeInvariants,
    ) -> JsonValue {
        let invariants_digest = runtime_invariants.invariants_digest_hex.clone();

        let mut fields = BTreeMap::new();
        fields.insert("boot_id".to_string(), self.boot_id.clone());
        fields.insert("hostname".to_string(), self.hostname.clone());
        fields.insert("public_key".to_string(), self.public_key_b64.clone());
        fields.insert("role".to_string(), self.role.clone());
        fields.insert(
            "runtime_invariants_digest".to_string(),
            invariants_digest.clone(),
        );
        let (seal_key_sha256, cached_sev_snp_report) = self
            .seal_key_state
            .read()
            .map(|g| g.clone())
            .unwrap_or((None, None));
        if let Some(ref seal_digest) = seal_key_sha256 {
            fields.insert("seal_key_sha256".to_string(), seal_digest.clone());
            fields.insert(
                "sev_snp_report_data_version".to_string(),
                OUTBOUND_SEV_SNP_REPORT_DATA_VERSION.to_string(),
            );
        }
        if let Some(ref report) = cached_sev_snp_report {
            fields.insert("sev_snp_report".to_string(), report.clone());
        }

        let canonical = build_canonical_payload(OUTBOUND_ATTESTATION_VERSION, &fields);
        let signing_key = SigningKey::from_bytes(&self.signing_seed);
        let sig = signing_key.sign(canonical.as_bytes());
        let sig_b64 = BASE64.encode(&sig.to_bytes());

        let mut out = JsonMap::new();
        out.insert("version".into(), json!(OUTBOUND_ATTESTATION_VERSION));
        out.insert("hostname".into(), json!(self.hostname));
        out.insert("role".into(), json!(self.role));
        out.insert("boot_id".into(), json!(self.boot_id));
        out.insert("public_key".into(), json!(self.public_key_b64));
        out.insert("runtime_invariants_digest".into(), json!(invariants_digest));
        out.insert("runtime_invariants".into(), json!(runtime_invariants));
        if let Some(ref seal_digest) = seal_key_sha256 {
            out.insert("seal_key_sha256".into(), json!(seal_digest));
            out.insert(
                "sev_snp_report_data_version".into(),
                json!(OUTBOUND_SEV_SNP_REPORT_DATA_VERSION),
            );
        }
        if let Some(ref report) = cached_sev_snp_report {
            out.insert("sev_snp_report".into(), json!(report));
        }
        out.insert("signature".into(), json!(sig_b64));
        JsonValue::Object(out)
    }

    pub fn sign_send_receipt(&self, message_id: &str) -> JsonValue {
        self.sign_send_receipt_with_content(message_id, None)
    }

    pub fn sign_send_receipt_with_content(
        &self,
        message_id: &str,
        content_sha256: Option<&str>,
    ) -> JsonValue {
        let sent_at = format_utc_iso8601(SystemTime::now());
        self.sign_send_receipt_at_with_content(message_id, &sent_at, content_sha256)
    }

    pub fn sign_send_receipt_at(&self, message_id: &str, sent_at: &str) -> JsonValue {
        self.sign_send_receipt_at_with_content(message_id, sent_at, None)
    }

    pub fn sign_send_receipt_at_with_content(
        &self,
        message_id: &str,
        sent_at: &str,
        content_sha256: Option<&str>,
    ) -> JsonValue {
        let mut fields = BTreeMap::new();
        fields.insert("boot_id".to_string(), self.boot_id.clone());
        if let Some(digest) = content_sha256.filter(|s| !s.is_empty()) {
            fields.insert("content_sha256".to_string(), digest.to_string());
        }
        fields.insert("hostname".to_string(), self.hostname.clone());
        fields.insert("message_id".to_string(), message_id.to_string());
        fields.insert("public_key".to_string(), self.public_key_b64.clone());
        fields.insert("role".to_string(), self.role.clone());
        fields.insert("sent_at".to_string(), sent_at.to_string());

        let canonical = build_canonical_payload(SEND_RECEIPT_VERSION, &fields);
        let signing_key = SigningKey::from_bytes(&self.signing_seed);
        let sig = signing_key.sign(canonical.as_bytes());
        let sig_b64 = BASE64.encode(&sig.to_bytes());

        let mut out = JsonMap::new();
        out.insert("version".into(), json!(SEND_RECEIPT_VERSION));
        out.insert("hostname".into(), json!(self.hostname));
        out.insert("role".into(), json!(self.role));
        out.insert("boot_id".into(), json!(self.boot_id));
        out.insert("public_key".into(), json!(self.public_key_b64));
        out.insert("message_id".into(), json!(message_id));
        if let Some(digest) = content_sha256.filter(|s| !s.is_empty()) {
            out.insert("content_sha256".into(), json!(digest));
        }
        out.insert("sent_at".into(), json!(sent_at));
        out.insert("signature".into(), json!(sig_b64));
        JsonValue::Object(out)
    }
}

pub fn build_canonical_payload(version: &str, fields: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(version);
    out.push('\n');
    for (k, v) in fields {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

fn normalize_role(raw_role: Option<&str>, hostname: &str) -> String {
    match raw_role
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("primary") => "primary".to_string(),
        Some("backup") => "backup".to_string(),
        _ if hostname == "mx.elektrine.com" => "primary".to_string(),
        _ => "backup".to_string(),
    }
}

fn read_boot_id() -> Result<String, io::Error> {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.len() <= 90 {
            return Ok(trimmed.to_string());
        }
    }

    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix)
        .map_err(|_| io::Error::other("OS CSPRNG unavailable for ephemeral boot_id"))?;
    Ok(format!("ephemeral-{}", HEXLOWER.encode(&suffix)))
}

const SEV_SNP_REPORT_BYTES: usize = 1184;
const SEV_SNP_RESP_HEADER_BYTES: usize = 32;

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SnpGuestRequestIoctl {
    msg_version: u8,
    req_data: u64,
    resp_data: u64,
    exitinfo2: u64,
}

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SnpReportReq {
    user_data: [u8; 64],
    vmpl: u32,
    rsvd: [u8; 28],
}

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SnpReportResp {
    data: [u8; 4000],
}

pub fn seal_key_bundle_sha256_hex(
    key_id: &str,
    x25519_pub_b64: &str,
    xwing_pub_b64: &str,
    ed25519_pub_b64: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mta-outbound-seal-key-v1\0");
    hasher.update(key_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(x25519_pub_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(xwing_pub_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(ed25519_pub_b64.as_bytes());
    HEXLOWER.encode(&hasher.finalize())
}

pub fn canonical_sealed_envelope_digest_hex(env_val: &JsonValue) -> Option<String> {
    let obj = env_val.as_object()?;
    let payload_nonce = obj.get("payload_nonce")?.as_str()?.trim();
    let tag = obj.get("tag")?.as_str()?.trim();
    let ciphertext = obj.get("ciphertext")?.as_str()?.trim();
    if payload_nonce.is_empty() || tag.is_empty() || ciphertext.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"sealed_envelope:");
    hasher.update(payload_nonce.as_bytes());
    hasher.update(b":");
    hasher.update(tag.as_bytes());
    hasher.update(b":");
    hasher.update(ciphertext.as_bytes());
    Some(HEXLOWER.encode(&hasher.finalize()))
}

pub fn canonical_send_body_digest_hex(body_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"send_body:");
    hasher.update(body_bytes);
    HEXLOWER.encode(&hasher.finalize())
}

pub fn sev_snp_report_user_data(public_key_b64: &str) -> [u8; 64] {
    Sha512::digest(public_key_b64.as_bytes()).into()
}

pub fn sev_snp_report_user_data_v2(
    public_key_b64: &str,
    hostname: &str,
    role: &str,
    boot_id: &str,
    seal_key_sha256: &str,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(b"mta-outbound-sev-snp-v2\0");
    hasher.update(public_key_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(hostname.as_bytes());
    hasher.update(b"\0");
    hasher.update(role.as_bytes());
    hasher.update(b"\0");
    hasher.update(boot_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(seal_key_sha256.as_bytes());
    hasher.finalize().into()
}

pub fn encode_sev_guest_response(raw_resp: &[u8]) -> Option<String> {
    if raw_resp.len() < SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES {
        return None;
    }
    let status = u32::from_le_bytes(raw_resp[0..4].try_into().ok()?);
    let report_size = u32::from_le_bytes(raw_resp[4..8].try_into().ok()?) as usize;
    if status != 0 || report_size != SEV_SNP_REPORT_BYTES {
        return None;
    }
    let end = SEV_SNP_RESP_HEADER_BYTES + report_size;
    Some(BASE64.encode(&raw_resp[SEV_SNP_RESP_HEADER_BYTES..end]))
}

#[cfg(test)]
fn read_sev_snp_report_env() -> Option<String> {
    for var in ["ELEKTRINE_SEV_SNP_REPORT_B64", "ELEKTRINE_SEV_SNP_REPORT"] {
        if let Ok(raw) = env::var(var) {
            let trimmed = raw.trim();
            if trimmed.len() >= 16 && trimmed.len() <= 8192 && !trimmed.contains(['\n', '\r', '\0'])
            {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(not(test))]
fn read_sev_snp_report_env() -> Option<String> {
    None
}

fn capture_sev_snp_report(user_data: [u8; 64]) -> Option<String> {
    if let Some(explicit) = read_sev_snp_report_env() {
        return Some(explicit);
    }

    #[cfg(target_os = "linux")]
    {
        open_and_ioctl_sev_guest(user_data)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = user_data;
        None
    }
}

#[cfg(target_os = "linux")]
fn open_and_ioctl_sev_guest(user_data: [u8; 64]) -> Option<String> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    const SNP_GET_REPORT: u64 = 0xC020_5300;

    let path = Path::new("/dev/sev-guest");
    if !path.exists() {
        return None;
    }

    let file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("WARN: /dev/sev-guest present but open failed: {err}");
            return None;
        }
    };

    let req = SnpReportReq {
        user_data,
        vmpl: 0,
        rsvd: [0u8; 28],
    };
    let mut resp = SnpReportResp { data: [0u8; 4000] };
    let mut ioctl_arg = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&req as *const SnpReportReq) as u64,
        resp_data: (&mut resp as *mut SnpReportResp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: Standard Linux `/dev/sev-guest` `SNP_GET_REPORT` ioctl with
    // properly aligned UAPI request and response structs kept alive across the call.
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            SNP_GET_REPORT as libc::Ioctl,
            &mut ioctl_arg as *mut SnpGuestRequestIoctl,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!(
            "WARN: /dev/sev-guest SNP_GET_REPORT ioctl failed ({err}, exitinfo2=0x{:x})",
            ioctl_arg.exitinfo2
        );
        return None;
    }

    let encoded = encode_sev_guest_response(&resp.data);
    if encoded.is_none() {
        let status = u32::from_le_bytes(resp.data[0..4].try_into().unwrap_or([0; 4]));
        let report_size = u32::from_le_bytes(resp.data[4..8].try_into().unwrap_or([0; 4]));
        eprintln!(
            "WARN: /dev/sev-guest returned invalid report envelope (status={status}, size={report_size})"
        );
    }
    encoded
}

pub fn format_utc_iso8601(ts: SystemTime) -> String {
    let secs = ts
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[test]
    fn outbound_attestation_and_send_receipt_verify_and_detect_tamper() {
        let identity =
            OutboundAttestationIdentity::capture("mx.elektrine.com.".into(), None).unwrap();
        assert_eq!(identity.hostname(), "mx.elektrine.com");
        assert_eq!(identity.role(), "primary");

        let pub_raw = BASE64.decode(identity.public_key_b64().as_bytes()).unwrap();
        let pub_arr: [u8; 32] = pub_raw.try_into().unwrap();
        let vk = VerifyingKey::from_bytes(&pub_arr).unwrap();

        let att = identity.build_signed_attestation();
        assert_eq!(att["version"], OUTBOUND_ATTESTATION_VERSION);
        assert_eq!(att["hostname"], "mx.elektrine.com");
        assert_eq!(att["role"], "primary");
        let parsed_inv: RuntimeInvariants =
            serde_json::from_value(att["runtime_invariants"].clone()).unwrap();
        assert!(parsed_inv.verify_digest());
        assert_eq!(
            att["runtime_invariants_digest"].as_str().unwrap(),
            parsed_inv.invariants_digest_hex
        );

        let mut att_fields = BTreeMap::new();
        att_fields.insert("boot_id".into(), att["boot_id"].as_str().unwrap().into());
        att_fields.insert("hostname".into(), att["hostname"].as_str().unwrap().into());
        att_fields.insert(
            "public_key".into(),
            att["public_key"].as_str().unwrap().into(),
        );
        att_fields.insert("role".into(), att["role"].as_str().unwrap().into());
        att_fields.insert(
            "runtime_invariants_digest".into(),
            att["runtime_invariants_digest"].as_str().unwrap().into(),
        );
        if let Some(report) = att.get("sev_snp_report").and_then(|v| v.as_str()) {
            att_fields.insert("sev_snp_report".into(), report.into());
        }
        let att_canonical = build_canonical_payload(OUTBOUND_ATTESTATION_VERSION, &att_fields);
        let att_sig_raw = BASE64
            .decode(att["signature"].as_str().unwrap().as_bytes())
            .unwrap();
        let att_sig = Signature::from_slice(&att_sig_raw).unwrap();
        vk.verify(att_canonical.as_bytes(), &att_sig)
            .expect("valid outbound attestation signature");

        let mut tampered_att_fields = att_fields.clone();
        tampered_att_fields.insert("runtime_invariants_digest".into(), "0".repeat(64));
        let tampered_att_canonical =
            build_canonical_payload(OUTBOUND_ATTESTATION_VERSION, &tampered_att_fields);
        assert!(
            vk.verify(tampered_att_canonical.as_bytes(), &att_sig)
                .is_err(),
            "tampered runtime_invariants_digest must fail verification"
        );

        let receipt =
            identity.sign_send_receipt_at("<msg-123@elektrine.com>", "2026-12-04T12:00:00Z");
        assert_eq!(receipt["version"], SEND_RECEIPT_VERSION);
        assert_eq!(receipt["hostname"], "mx.elektrine.com");
        assert_eq!(receipt["role"], "primary");
        assert_eq!(receipt["message_id"], "<msg-123@elektrine.com>");
        assert_eq!(receipt["sent_at"], "2026-12-04T12:00:00Z");

        let mut receipt_fields = BTreeMap::new();
        receipt_fields.insert(
            "boot_id".into(),
            receipt["boot_id"].as_str().unwrap().into(),
        );
        receipt_fields.insert(
            "hostname".into(),
            receipt["hostname"].as_str().unwrap().into(),
        );
        receipt_fields.insert(
            "message_id".into(),
            receipt["message_id"].as_str().unwrap().into(),
        );
        receipt_fields.insert(
            "public_key".into(),
            receipt["public_key"].as_str().unwrap().into(),
        );
        receipt_fields.insert("role".into(), receipt["role"].as_str().unwrap().into());
        receipt_fields.insert(
            "sent_at".into(),
            receipt["sent_at"].as_str().unwrap().into(),
        );
        let receipt_canonical = build_canonical_payload(SEND_RECEIPT_VERSION, &receipt_fields);
        let receipt_sig_raw = BASE64
            .decode(receipt["signature"].as_str().unwrap().as_bytes())
            .unwrap();
        let receipt_sig = Signature::from_slice(&receipt_sig_raw).unwrap();
        vk.verify(receipt_canonical.as_bytes(), &receipt_sig)
            .expect("valid send receipt signature");

        let mut tampered_id = receipt_fields.clone();
        tampered_id.insert("message_id".into(), "<tampered@elektrine.com>".into());
        let tampered_id_canonical = build_canonical_payload(SEND_RECEIPT_VERSION, &tampered_id);
        assert!(
            vk.verify(tampered_id_canonical.as_bytes(), &receipt_sig)
                .is_err(),
            "tampered message_id must fail verification"
        );

        let mut tampered_host = receipt_fields;
        tampered_host.insert("hostname".into(), "mail.elektrine.com".into());
        let tampered_host_canonical = build_canonical_payload(SEND_RECEIPT_VERSION, &tampered_host);
        assert!(
            vk.verify(tampered_host_canonical.as_bytes(), &receipt_sig)
                .is_err(),
            "tampered hostname must fail verification"
        );
    }

    #[test]
    fn outbound_attestation_binds_seal_key_and_content_sha256_in_receipt() {
        let seal_hash = seal_key_bundle_sha256_hex("key-1", "x25519pub", "xwingpub", "ed25519pub");
        assert_eq!(seal_hash.len(), 64);
        assert_ne!(
            seal_hash,
            seal_key_bundle_sha256_hex("key-1", "x25519pub", "xwingpub", "other-ed25519")
        );

        let rd1 = sev_snp_report_user_data_v2(
            "pubA",
            "mx.elektrine.com",
            "primary",
            "boot-1",
            &seal_hash,
        );
        let rd2 = sev_snp_report_user_data_v2("pubA", "mx.elektrine.com", "primary", "boot-1", "");
        assert_ne!(rd1, rd2, "seal_key_sha256 must alter v2 REPORT_DATA");

        let identity = OutboundAttestationIdentity::capture_with_seal_key(
            "mx.elektrine.com".to_string(),
            Some("primary".to_string()),
            Some(seal_hash.clone()),
        )
        .expect("capture identity with seal key");

        let att = identity.build_signed_attestation();
        assert_eq!(att["seal_key_sha256"], seal_hash);

        let env_val = json!({
            "payload_nonce": "nonce123",
            "tag": "tag456",
            "ciphertext": "cipher789"
        });
        let content_digest = canonical_sealed_envelope_digest_hex(&env_val).expect("digest");
        assert_eq!(content_digest.len(), 64);

        let body_digest = canonical_send_body_digest_hex(b"hello world");
        assert_eq!(body_digest.len(), 64);
        assert_ne!(content_digest, body_digest);

        let receipt = identity.sign_send_receipt_at_with_content(
            "<bound@elektrine.com>",
            "2026-12-04T12:00:00Z",
            Some(&content_digest),
        );
        assert_eq!(receipt["content_sha256"], content_digest);

        let pub_raw = BASE64.decode(identity.public_key_b64().as_bytes()).unwrap();
        let vk = VerifyingKey::from_bytes(&pub_raw.try_into().unwrap()).unwrap();
        let mut fields = BTreeMap::new();
        for k in [
            "boot_id",
            "content_sha256",
            "hostname",
            "message_id",
            "public_key",
            "role",
            "sent_at",
        ] {
            fields.insert(k.to_string(), receipt[k].as_str().unwrap().to_string());
        }
        let canonical = build_canonical_payload(SEND_RECEIPT_VERSION, &fields);
        let sig_raw = BASE64
            .decode(receipt["signature"].as_str().unwrap().as_bytes())
            .unwrap();
        let sig = Signature::from_slice(&sig_raw).unwrap();
        vk.verify(canonical.as_bytes(), &sig)
            .expect("content-bound receipt signature verifies");

        fields.insert("content_sha256".into(), "0".repeat(64));
        let tampered = build_canonical_payload(SEND_RECEIPT_VERSION, &fields);
        assert!(vk.verify(tampered.as_bytes(), &sig).is_err());
    }
}
