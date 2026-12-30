//! Native Rust helpers for `elektrine-node-bootstrap.sh` (`node` UKI profile),
//! eliminating `python3`, `curl`, and `jq` from the dedicated-node Measured Boot UKI.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
#[cfg(any(test, feature = "test-hooks"))]
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use elektrine_core::ohttp::{x25519_diffie_hellman, x25519_public_key_from_secret};
use elektrine_core::runtime_invariants::{FORBIDDEN_SHELL_PATHS, RuntimeInvariants};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::bootstrap::parse_ed25519_signing_key;
use crate::http_client::{http_request, validate_control_plane_url, validate_loopback_url};
use crate::sev_snp::fetch_attestation_report_from_dev;

const CONTROL_PLANE_PUBKEY_PATH: &str = "/etc/elektrine/control-plane-pubkey.ed25519";

const MANAGED_DAEMONS: &[&str] = &[
    "mta-inbound",
    "mta-outbound",
    "elektrine-edge",
    "maid-node",
    "kt-witness",
    "monarch",
    "elektrine-dns-mirror",
    "elektrine-dns-m",
    "elektrine-node-apps",
    "elektrine-node-",
    "elektrined",
];

fn is_managed_daemon(name: &str) -> bool {
    MANAGED_DAEMONS.contains(&name)
}

/// Computes `SHA-512("elektrine-dedicated-node-sev-snp-v1\0" || pub_b64 || "\0" || norm_host || "\0" || boot_id || "\0" || role_mask_digest)`.
pub fn compute_dedicated_node_report_data(
    pub_b64: &str,
    hostname: &str,
    boot_id: &str,
    role_mask_digest: &str,
) -> [u8; 64] {
    let norm_host = hostname.trim().trim_matches('.').to_ascii_lowercase();
    let mut hasher = Sha512::new();
    hasher.update(b"elektrine-dedicated-node-sev-snp-v1\0");
    hasher.update(pub_b64.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(norm_host.as_bytes());
    hasher.update(b"\0");
    hasher.update(boot_id.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(role_mask_digest.trim().to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// Computes `REPORT_DATA` binding `isolation_level` and `control_plane_admin_mode`
/// into hardware-attested SEV-SNP `REPORT_DATA` when either field is present,
/// falling back to `elektrine-dedicated-node-sev-snp-v1` when both are empty.
pub fn compute_dedicated_node_report_data_with_isolation(
    pub_b64: &str,
    hostname: &str,
    boot_id: &str,
    role_mask_digest: &str,
    isolation_level: &str,
    control_plane_admin_mode: &str,
) -> [u8; 64] {
    let iso = isolation_level.trim().to_ascii_lowercase();
    let admin = control_plane_admin_mode.trim().to_ascii_lowercase();
    if iso.is_empty() && admin.is_empty() {
        return compute_dedicated_node_report_data(pub_b64, hostname, boot_id, role_mask_digest);
    }
    let norm_host = hostname.trim().trim_matches('.').to_ascii_lowercase();
    let mut hasher = Sha512::new();
    hasher.update(b"elektrine-dedicated-node-sev-snp-v2\0");
    hasher.update(pub_b64.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(norm_host.as_bytes());
    hasher.update(b"\0");
    hasher.update(boot_id.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(role_mask_digest.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(iso.as_bytes());
    hasher.update(b"\0");
    hasher.update(admin.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// Computes `SHA-512("elektrine-node-bootstrap-v1:" || node_id || ":" || bootstrap_nonce || ":" || x25519_pub_b64)`.
pub fn compute_node_bootstrap_report_data(
    node_id: &str,
    bootstrap_nonce: &str,
    x25519_pub_b64: &str,
) -> [u8; 64] {
    let binding = format!(
        "elektrine-node-bootstrap-v1:{}:{}:{}",
        node_id.trim(),
        bootstrap_nonce.trim(),
        x25519_pub_b64.trim()
    );
    let digest = Sha512::digest(binding.as_bytes());
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// Generates a random RFC 4122 UUID v4 string.
pub fn generate_uuid_v4() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("getrandom failed: {e}"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        HEXLOWER.encode(&b[0..4]),
        HEXLOWER.encode(&b[4..6]),
        HEXLOWER.encode(&b[6..8]),
        HEXLOWER.encode(&b[8..10]),
        HEXLOWER.encode(&b[10..16]),
    ))
}

/// Returns `true` iff at least one managed Elektrine daemon is present in
/// `proc_root` and every found managed daemon explicitly reports `VmLck > 0 kB`.
/// Fails closed (`false`) if `proc_root` is unreadable, no managed daemon is
/// found, or any managed daemon has missing/zero `VmLck`.
pub fn detect_managed_daemons_mlockall(proc_root: &Path) -> bool {
    let Ok(entries) = fs::read_dir(proc_root) else {
        return false;
    };
    let mut found = 0usize;
    let mut all_locked = true;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name_str) = name_os.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(content) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let mut proc_name = "";
        let mut vmlck_kb: Option<u64> = None;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("Name:") {
                proc_name = rest.trim();
            } else if let Some(rest) = line.strip_prefix("VmLck:")
                && let Some(num) = rest.split_whitespace().next()
                && let Ok(val) = num.parse::<u64>()
            {
                vmlck_kb = Some(val);
            }
        }
        if is_managed_daemon(proc_name) {
            found += 1;
            if !matches!(vmlck_kb, Some(val) if val > 0) {
                all_locked = false;
            }
        }
    }
    found > 0 && all_locked
}

fn limits_core_is_zero(limits_path: &Path) -> Option<bool> {
    let content = fs::read_to_string(limits_path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Max core file size") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                return Some(parts[0] == "0" && parts[1] == "0");
            }
        }
    }
    None
}

/// Returns `"true"` iff at least one managed Elektrine daemon is present in
/// `proc_root` and every found managed daemon explicitly reports `Max core file size 0 0`.
/// Never fabricates `"true"` from `/proc/self/limits` when no managed daemons are found
/// or when `proc_root` is unreadable; fails closed (`"false"`).
pub fn detect_rlimit_core_zero(proc_root: &Path) -> &'static str {
    let Ok(entries) = fs::read_dir(proc_root) else {
        return "false";
    };
    let mut found = 0usize;
    let mut all_zero = true;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name_str) = name_os.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(content) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let proc_name = content
            .lines()
            .find_map(|l| l.strip_prefix("Name:").map(str::trim))
            .unwrap_or("");
        if is_managed_daemon(proc_name) {
            found += 1;
            if limits_core_is_zero(&entry.path().join("limits")) != Some(true) {
                all_zero = false;
            }
        }
    }
    if found > 0 && all_zero {
        "true"
    } else {
        "false"
    }
}

fn env_var(key: &str) -> String {
    std::env::var(key).unwrap_or_default()
}

fn to_bool(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "on"
    )
}

fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_onion(s: &str) -> bool {
    let Some(stem) = s.strip_suffix(".onion") else {
        return false;
    };
    stem.len() == 56 && stem.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

fn resolve_runtime_invariant_paths() -> (String, String, String, String) {
    #[cfg(any(test, feature = "test-hooks"))]
    {
        let mounts_path = {
            let v = env_var("NODE_ATT_PROC_MOUNTS_FILE");
            if v.is_empty() {
                "/proc/mounts".to_string()
            } else {
                v
            }
        };
        let meminfo_path = {
            let v = env_var("NODE_ATT_PROC_MEMINFO_FILE");
            if v.is_empty() {
                "/proc/meminfo".to_string()
            } else {
                v
            }
        };
        let proc_net_dir = {
            let v = env_var("NODE_ATT_PROC_NET_DIR");
            if v.is_empty() {
                "/proc/net".to_string()
            } else {
                v
            }
        };
        let shell_root = env_var("NODE_ATT_SHELL_ROOT");
        (mounts_path, meminfo_path, proc_net_dir, shell_root)
    }
    #[cfg(not(any(test, feature = "test-hooks")))]
    {
        (
            "/proc/mounts".to_string(),
            "/proc/meminfo".to_string(),
            "/proc/net".to_string(),
            String::new(),
        )
    }
}

fn collect_runtime_invariants_from_paths(
    mounts_path: &str,
    meminfo_path: &str,
    proc_net_dir: &str,
    shell_root: &str,
) -> Option<RuntimeInvariants> {
    let proc_mounts = fs::read_to_string(mounts_path).ok()?;
    // Fail closed if /proc/meminfo cannot be read or lacks SwapTotal (never fabricate 0 swap).
    let proc_meminfo = match fs::read_to_string(meminfo_path) {
        Ok(content) if content.contains("SwapTotal:") => content,
        _ => format!("SwapTotal: {} kB\n", u64::MAX),
    };

    let mut present_shells: Vec<&'static str> = Vec::new();
    for &sp in FORBIDDEN_SHELL_PATHS {
        let check_path = if shell_root.is_empty() {
            sp.to_string()
        } else {
            format!("{}{sp}", shell_root.trim_end_matches('/'))
        };
        if Path::new(&check_path).exists() {
            present_shells.push(sp);
        }
    }

    let mut net_tables: Vec<String> = Vec::new();
    let mut required_net_failed = false;
    for (name, required) in [
        ("tcp", true),
        ("tcp6", false),
        ("udp", true),
        ("udp6", false),
    ] {
        let p = Path::new(proc_net_dir).join(name);
        match fs::read_to_string(&p) {
            Ok(text) => net_tables.push(text),
            Err(err) if !required && err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                required_net_failed = true;
            }
        }
    }
    // Fail closed if required /proc/net/* tables cannot be read (matches elektrine-core).
    if required_net_failed || net_tables.is_empty() {
        net_tables.push("   0: 00000000:0000 00000000:0202 01 0:0 0:0 0 0 0 0 1\n".to_string());
    }
    let net_refs: Vec<&str> = net_tables.iter().map(String::as_str).collect();

    Some(RuntimeInvariants::from_inputs(
        &proc_mounts,
        &proc_meminfo,
        &present_shells,
        &net_refs,
    ))
}

fn collect_runtime_invariants_from_env() -> Option<RuntimeInvariants> {
    let (mounts_path, meminfo_path, proc_net_dir, shell_root) = resolve_runtime_invariant_paths();
    collect_runtime_invariants_from_paths(&mounts_path, &meminfo_path, &proc_net_dir, &shell_root)
}

fn canonical_json_scalar(val: &Value) -> String {
    match val {
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Builds and Ed25519-signs `dedicated-node-attest-v1` JSON from `NODE_ATT_*`
/// environment variables, matching `Elektrine.Compute.record_node_attestation/3` bit-for-bit.
pub fn build_attestation_json_from_env() -> Result<String, String> {
    let version = env_var("NODE_ATT_VERSION");
    let hostname = env_var("NODE_ATT_HOSTNAME");
    let role_mask_digest = env_var("NODE_ATT_ROLE_MASK_DIGEST")
        .trim()
        .to_ascii_lowercase();
    let boot_id = env_var("NODE_ATT_BOOT_ID");
    let key_pem_path = env_var("NODE_ATT_KEY_PEM");
    if version.is_empty() || hostname.is_empty() || key_pem_path.is_empty() {
        return Err("missing required NODE_ATT_* env vars".to_string());
    }

    let key_pem_raw = Zeroizing::new(
        fs::read_to_string(&key_pem_path)
            .map_err(|e| format!("failed to read {key_pem_path}: {e}"))?,
    );
    let signing_key = parse_ed25519_signing_key(&key_pem_raw)?;
    let pub_b64 = BASE64.encode(signing_key.verifying_key().as_bytes());

    let isolation_level = env_var("NODE_ATT_ISOLATION_LEVEL")
        .trim()
        .to_ascii_lowercase();
    if !isolation_level.is_empty()
        && !matches!(
            isolation_level.as_str(),
            "hardware_isolated" | "operator_managed_tee"
        )
    {
        return Err(format!("invalid NODE_ATT_ISOLATION_LEVEL: {isolation_level}"));
    }
    let control_plane_admin_mode = env_var("NODE_ATT_CONTROL_PLANE_ADMIN_MODE")
        .trim()
        .to_ascii_lowercase();
    if !control_plane_admin_mode.is_empty()
        && !matches!(control_plane_admin_mode.as_str(), "enabled" | "disabled")
    {
        return Err(format!(
            "invalid NODE_ATT_CONTROL_PLANE_ADMIN_MODE: {control_plane_admin_mode}"
        ));
    }

    let report_data = compute_dedicated_node_report_data_with_isolation(
        &pub_b64,
        &hostname,
        &boot_id,
        &role_mask_digest,
        &isolation_level,
        &control_plane_admin_mode,
    );

    let rd_out_path = env_var("NODE_ATT_REPORT_DATA_OUT");
    let rd_out_path = rd_out_path.trim();
    if !rd_out_path.is_empty() {
        let out_p = Path::new(rd_out_path);
        let parent = out_p
            .parent()
            .ok_or_else(|| format!("invalid report_data output path: {rd_out_path}"))?;
        let base = out_p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid report_data filename: {rd_out_path}"))?;
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|e| format!("getrandom failed: {e}"))?;
        let tmp_rd = parent.join(format!(".{base}.tmp.{}", HEXLOWER.encode(&rand_bytes)));
        let rd_text = format!("{}\n", HEXLOWER.encode(&report_data));
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts
                .open(&tmp_rd)
                .map_err(|e| format!("failed to create {}: {e}", tmp_rd.display()))?;
            if let Err(e) = f.write_all(rd_text.as_bytes()) {
                let _ = fs::remove_file(&tmp_rd);
                return Err(format!("failed to write {}: {e}", tmp_rd.display()));
            }
        }
        if let Err(e) = fs::rename(&tmp_rd, out_p) {
            let _ = fs::remove_file(&tmp_rd);
            return Err(format!(
                "failed to rename {} -> {rd_out_path}: {e}",
                tmp_rd.display()
            ));
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    let mut sev_report = env_var("NODE_ATT_SEV_REPORT_B64").trim().to_string();
    #[cfg(not(any(test, feature = "test-hooks")))]
    let mut sev_report = String::new();

    if sev_report.is_empty() {
        #[cfg(any(test, feature = "test-hooks"))]
        let sev_dev_env = env_var("NODE_ATT_SEV_GUEST_DEV");
        #[cfg(not(any(test, feature = "test-hooks")))]
        let sev_dev_env = String::new();

        let sev_dev = if sev_dev_env.is_empty() {
            "/dev/sev-guest"
        } else {
            sev_dev_env.as_str()
        };
        if let Ok((raw_report, _meas)) =
            fetch_attestation_report_from_dev(Path::new(sev_dev), &report_data)
        {
            sev_report = BASE64.encode(&raw_report);
        }
    }

    let mut measurements: BTreeMap<String, Value> = BTreeMap::new();
    measurements.insert("hostname".into(), Value::String(hostname));
    measurements.insert("role_mask_digest".into(), Value::String(role_mask_digest));
    measurements.insert(
        "ram_only".into(),
        Value::Bool(to_bool(&env_var("NODE_ATT_RAM_ONLY"))),
    );
    measurements.insert(
        "readonly_root".into(),
        Value::Bool(to_bool(&env_var("NODE_ATT_READONLY_ROOT"))),
    );
    let mlockall_active = {
        let env_flag = to_bool(&env_var("NODE_ATT_MLOCKALL_ACTIVE"));
        #[cfg(all(not(any(test, feature = "test-hooks")), target_os = "linux"))]
        {
            env_flag && detect_managed_daemons_mlockall(Path::new("/proc"))
        }
        #[cfg(all(not(any(test, feature = "test-hooks")), not(target_os = "linux")))]
        {
            let _ = env_flag;
            false
        }
        #[cfg(any(test, feature = "test-hooks"))]
        {
            env_flag
        }
    };
    let rlimit_core_zero = {
        let env_flag = to_bool(&env_var("NODE_ATT_RLIMIT_CORE_ZERO"));
        #[cfg(all(not(any(test, feature = "test-hooks")), target_os = "linux"))]
        {
            env_flag && detect_rlimit_core_zero(Path::new("/proc")) == "true"
        }
        #[cfg(all(not(any(test, feature = "test-hooks")), not(target_os = "linux")))]
        {
            let _ = env_flag;
            false
        }
        #[cfg(any(test, feature = "test-hooks"))]
        {
            env_flag
        }
    };
    measurements.insert("mlockall_active".into(), Value::Bool(mlockall_active));
    measurements.insert("rlimit_core_zero".into(), Value::Bool(rlimit_core_zero));
    let swap_bytes = env_var("NODE_ATT_SWAP_BYTES")
        .trim()
        .parse::<i64>()
        .unwrap_or(0)
        .max(0) as u64;
    measurements.insert("swap_bytes".into(), Value::Number(swap_bytes.into()));
    measurements.insert("boot_id".into(), Value::String(boot_id));
    measurements.insert(
        "kernel_release".into(),
        Value::String(env_var("NODE_ATT_KERNEL_RELEASE").trim().to_string()),
    );
    measurements.insert(
        "binary_sha256".into(),
        Value::String(
            env_var("NODE_ATT_BINARY_SHA256")
                .trim()
                .to_ascii_lowercase(),
        ),
    );
    measurements.insert(
        "booted_at".into(),
        Value::String(env_var("NODE_ATT_BOOTED_AT").trim().to_string()),
    );
    measurements.insert(
        "attested_at".into(),
        Value::String(env_var("NODE_ATT_ATTESTED_AT").trim().to_string()),
    );

    if !sev_report.is_empty() {
        measurements.insert("sev_snp_report".into(), Value::String(sev_report));
    }

    let onion = env_var("NODE_ATT_ONION").trim().to_ascii_lowercase();
    if is_valid_onion(&onion) {
        measurements.insert("onion_address".into(), Value::String(onion));
    }

    let wg_pub = env_var("NODE_ATT_WG_PUBKEY").trim().to_string();
    if !wg_pub.is_empty() {
        measurements.insert("wg_public_key".into(), Value::String(wg_pub));
    }

    let kt_pub = env_var("NODE_ATT_KT_PUBKEY").trim().to_string();
    if !kt_pub.is_empty() {
        measurements.insert("kt_witness_public_key".into(), Value::String(kt_pub));
    }

    let monarch_pub = env_var("NODE_ATT_MONARCH_R255_PUBKEY_HEX")
        .trim()
        .to_ascii_lowercase();
    if is_valid_hex64(&monarch_pub) {
        measurements.insert("monarch_r255_pubkey_hex".into(), Value::String(monarch_pub));
    }

    let tls_cert_sha = env_var("NODE_ATT_TLS_CERT_SHA256")
        .trim()
        .to_ascii_lowercase();
    if is_valid_hex64(&tls_cert_sha) {
        measurements.insert("tls_cert_sha256".into(), Value::String(tls_cert_sha));
    }

    let tls_spki_sha = env_var("NODE_ATT_TLS_SPKI_SHA256")
        .trim()
        .to_ascii_lowercase();
    if is_valid_hex64(&tls_spki_sha) {
        measurements.insert("tls_spki_sha256".into(), Value::String(tls_spki_sha));
    }

    let kernel_lockdown = env_var("NODE_ATT_KERNEL_LOCKDOWN")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        kernel_lockdown.as_str(),
        "none" | "integrity" | "confidentiality"
    ) {
        measurements.insert("kernel_lockdown".into(), Value::String(kernel_lockdown));
    }

    let ech_cfg = env_var("NODE_ATT_ECH_CFG").trim().to_string();
    if !ech_cfg.is_empty() {
        let ech_sha = HEXLOWER.encode(&Sha256::digest(ech_cfg.as_bytes()));
        measurements.insert("ech_config_list_b64".into(), Value::String(ech_cfg));
        measurements.insert("ech_sha256".into(), Value::String(ech_sha));
    }

    let ohttp_cfg = env_var("NODE_ATT_OHTTP_CFG").trim().to_string();
    if !ohttp_cfg.is_empty() {
        let ohttp_sha = HEXLOWER.encode(&Sha256::digest(ohttp_cfg.as_bytes()));
        measurements.insert("ohttp_key_config_b64".into(), Value::String(ohttp_cfg));
        measurements.insert("ohttp_sha256".into(), Value::String(ohttp_sha));
    }

    let runtime_invariants = collect_runtime_invariants_from_env();
    if let Some(ref inv) = runtime_invariants {
        measurements.insert(
            "runtime_invariants_digest".into(),
            Value::String(inv.invariants_digest_hex.clone()),
        );
    }

    if let Ok(apps_seq) = env_var("NODE_ATT_NODE_APPS_STATE_SEQ")
        .trim()
        .parse::<u64>()
        && apps_seq > 0
    {
        measurements.insert("node_apps_state_seq".into(), Value::Number(apps_seq.into()));
    }

    if !isolation_level.is_empty() {
        measurements.insert("isolation_level".into(), Value::String(isolation_level));
    }
    if !control_plane_admin_mode.is_empty() {
        measurements.insert(
            "control_plane_admin_mode".into(),
            Value::String(control_plane_admin_mode),
        );
    }

    let mut canonical = format!("{version}\n");
    for (k, v) in &measurements {
        if !v.is_null() && !v.is_object() {
            canonical.push_str(k);
            canonical.push('=');
            canonical.push_str(&canonical_json_scalar(v));
            canonical.push('\n');
        }
    }

    let sig = signing_key.sign(canonical.as_bytes());
    let sig_b64 = BASE64.encode(&sig.to_bytes());

    let mut meas_map = Map::new();
    for (k, v) in measurements {
        meas_map.insert(k, v);
    }

    let mut payload = Map::new();
    payload.insert("measurements".into(), Value::Object(meas_map));
    payload.insert("public_key".into(), Value::String(pub_b64));
    if let Some(inv) = runtime_invariants {
        let inv_val = serde_json::to_value(inv)
            .map_err(|e| format!("failed to serialize runtime_invariants: {e}"))?;
        payload.insert("runtime_invariants".into(), inv_val);
    }
    payload.insert("signature".into(), Value::String(sig_b64));
    payload.insert("version".into(), Value::String(version));

    serde_json::to_string(&Value::Object(payload))
        .map_err(|e| format!("failed to serialize attestation payload: {e}"))
}

fn read_external_nic_bytes(net_dir: &Path) -> Option<(u64, u64)> {
    const SKIP_PREFIXES: &[&str] = &[
        "lo",
        "wg",
        "tun",
        "tap",
        "veth",
        "docker",
        "br-",
        "virbr",
        "tailscale",
        "wt",
        "sit",
        "gre",
    ];
    let entries = fs::read_dir(net_dir).ok()?;
    let mut ifaces: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    ifaces.sort();

    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let mut found = false;
    for iface in ifaces {
        if iface == "lo" || SKIP_PREFIXES.iter().any(|p| iface.starts_with(p)) {
            continue;
        }
        let stats = net_dir.join(&iface).join("statistics");
        let Ok(rx_s) = fs::read_to_string(stats.join("rx_bytes")) else {
            continue;
        };
        let Ok(tx_s) = fs::read_to_string(stats.join("tx_bytes")) else {
            continue;
        };
        if let (Ok(rx), Ok(tx)) = (rx_s.trim().parse::<u64>(), tx_s.trim().parse::<u64>()) {
            rx_total = rx_total.saturating_add(rx);
            tx_total = tx_total.saturating_add(tx);
            found = true;
        }
    }
    if found {
        Some((rx_total, tx_total))
    } else {
        None
    }
}

/// Builds dedicated-node heartbeat JSON from `NODE_HB_*` environment variables.
pub fn build_heartbeat_json_from_env() -> Result<String, String> {
    let roles = env_var("NODE_HB_ROLES");
    let uptime_secs = env_var("NODE_HB_UPTIME").trim().parse::<u64>().unwrap_or(0);
    let net_dir = {
        #[cfg(any(test, feature = "test-hooks"))]
        {
            let v = env_var("NODE_HB_NET_DIR");
            if v.is_empty() {
                "/sys/class/net".to_string()
            } else {
                v
            }
        }
        #[cfg(not(any(test, feature = "test-hooks")))]
        {
            "/sys/class/net".to_string()
        }
    };

    let mut metrics = Map::new();
    metrics.insert("roles".into(), Value::String(roles));
    metrics.insert("uptime_secs".into(), Value::Number(uptime_secs.into()));

    if let Some((rx, tx)) = read_external_nic_bytes(Path::new(&net_dir)) {
        metrics.insert("rx_bytes".into(), Value::Number(rx.into()));
        metrics.insert("tx_bytes".into(), Value::Number(tx.into()));
    }

    let digest = env_var("NODE_HB_DIGEST").trim().to_ascii_lowercase();
    if is_valid_hex64(&digest) {
        metrics.insert("role_mask_digest".into(), Value::String(digest));
    }

    if let Ok(apps_seq) = env_var("NODE_HB_NODE_APPS_STATE_SEQ").trim().parse::<u64>()
        && apps_seq > 0
    {
        metrics.insert("node_apps_state_seq".into(), Value::Number(apps_seq.into()));
    }

    let mut payload = Map::new();
    payload.insert("metrics".into(), Value::Object(metrics));

    let onion = env_var("NODE_HB_ONION").trim().to_ascii_lowercase();
    if is_valid_onion(&onion) {
        payload.insert("onion_address".into(), Value::String(onion));
    }

    let ech = env_var("NODE_HB_ECH").trim().to_string();
    if !ech.is_empty() {
        payload.insert("ech_config_list_b64".into(), Value::String(ech));
    }

    let ohttp = env_var("NODE_HB_OHTTP").trim().to_string();
    if !ohttp.is_empty() {
        payload.insert("ohttp_key_config_b64".into(), Value::String(ohttp));
    }

    serde_json::to_string(&Value::Object(payload))
        .map_err(|e| format!("failed to serialize heartbeat payload: {e}"))
}

fn parse_pinned_ed25519_pubkeys(raw: &str) -> Result<Vec<VerifyingKey>, String> {
    let mut keys = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid 64-hex Ed25519 control-plane pubkey".to_string());
        }
        let decoded = HEXLOWER
            .decode(trimmed.to_ascii_lowercase().as_bytes())
            .map_err(|_| "failed decoding Ed25519 control-plane pubkey hex".to_string())?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| "invalid Ed25519 control-plane pubkey length".to_string())?;
        let vk = VerifyingKey::from_bytes(&arr)
            .map_err(|_| "invalid Ed25519 control-plane verifying key".to_string())?;
        keys.push(vk);
    }
    if keys.is_empty() {
        return Err("empty Ed25519 control-plane pubkey list".to_string());
    }
    Ok(keys)
}

fn load_bootstrap_control_plane_pubkeys() -> Result<Vec<VerifyingKey>, (u8, String)> {
    #[cfg(any(test, feature = "test-hooks"))]
    {
        let env_hex = env_var("NODE_BOOT_CONTROL_PLANE_PUBKEY_HEX");
        if !env_hex.trim().is_empty() {
            let keys = parse_pinned_ed25519_pubkeys(&env_hex).map_err(|e| {
                (
                    2u8,
                    format!("invalid NODE_BOOT_CONTROL_PLANE_PUBKEY_HEX: {e}"),
                )
            })?;
            return Ok(keys);
        }
        let env_file = env_var("NODE_BOOT_CONTROL_PLANE_PUBKEY_FILE");
        if !env_file.trim().is_empty() {
            let raw = fs::read_to_string(env_file.trim()).map_err(|e| {
                (
                    2u8,
                    format!("failed reading NODE_BOOT_CONTROL_PLANE_PUBKEY_FILE: {e}"),
                )
            })?;
            let keys = parse_pinned_ed25519_pubkeys(&raw).map_err(|e| {
                (
                    2u8,
                    format!("invalid NODE_BOOT_CONTROL_PLANE_PUBKEY_FILE: {e}"),
                )
            })?;
            return Ok(keys);
        }
    }
    let raw = fs::read_to_string(CONTROL_PLANE_PUBKEY_PATH).map_err(|e| {
        (
            2u8,
            format!("missing measured control-plane pubkey {CONTROL_PLANE_PUBKEY_PATH}: {e}"),
        )
    })?;
    parse_pinned_ed25519_pubkeys(&raw)
        .map_err(|e| (2u8, format!("invalid {CONTROL_PLANE_PUBKEY_PATH}: {e}")))
}

pub struct NodeBootstrapSignedBox<'a> {
    pub node_id: &'a str,
    pub bootstrap_nonce: &'a str,
    pub server_pub_b64: &'a str,
    pub iv_b64: &'a str,
    pub ciphertext: &'a [u8],
    pub tag_b64: &'a str,
}

pub fn build_node_bootstrap_signature_payload(signed: &NodeBootstrapSignedBox<'_>) -> String {
    let ct_hash = HEXLOWER.encode(&Sha256::digest(signed.ciphertext));
    format!(
        "elektrine-node-bootstrap-sig-v1\n{}\n{}\n{}\n{}\n{ct_hash}\n{}",
        signed.node_id,
        signed.bootstrap_nonce,
        signed.server_pub_b64,
        signed.iv_b64,
        signed.tag_b64
    )
}

pub fn verify_node_bootstrap_control_plane_signature(
    pinned_keys: &[VerifyingKey],
    signed: &NodeBootstrapSignedBox<'_>,
    sig_b64: &str,
) -> Result<(), String> {
    let sig_raw = BASE64
        .decode(sig_b64.trim().as_bytes())
        .map_err(|_| "malformed control_plane_signature base64".to_string())?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| "invalid control_plane_signature length".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = build_node_bootstrap_signature_payload(signed);
    if pinned_keys
        .iter()
        .any(|vk| vk.verify_strict(payload.as_bytes(), &sig).is_ok())
    {
        Ok(())
    } else {
        Err("attested bootstrap control_plane_signature verification failed".to_string())
    }
}

/// Exit code `0` = success (prints `node_env`), `2` = permanent/4xx error, `1` = transient retryable error.
pub fn run_node_attested_bootstrap_from_env() -> Result<String, (u8, String)> {
    let endpoint = env_var("NODE_BOOT_ENDPOINT");
    let node_id = env_var("NODE_BOOT_NODE_ID");
    let bootstrap_nonce = env_var("NODE_BOOT_NONCE");
    validate_control_plane_url(&endpoint).map_err(|e| (2u8, e))?;
    let pinned_cp_keys = load_bootstrap_control_plane_pubkeys()?;
    #[cfg(any(test, feature = "test-hooks"))]
    let sev_dev = env_var("NODE_BOOT_SEV_DEV");
    #[cfg(not(any(test, feature = "test-hooks")))]
    let sev_dev = String::new();
    #[cfg(any(test, feature = "test-hooks"))]
    let sev_cmd = env_var("NODE_BOOT_SEV_CMD");
    #[cfg(not(any(test, feature = "test-hooks")))]
    let sev_cmd = String::new();

    let mut guest_sk = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *guest_sk).map_err(|e| (2u8, format!("getrandom failed: {e}")))?;
    let guest_pub = x25519_public_key_from_secret(&guest_sk);
    let guest_pub_b64 = BASE64.encode(&guest_pub);

    let report_data =
        compute_node_bootstrap_report_data(&node_id, &bootstrap_nonce, &guest_pub_b64);

    #[cfg(any(test, feature = "test-hooks"))]
    let sev_report_b64 = if !sev_cmd.trim().is_empty() {
        let report_data_hex = HEXLOWER.encode(&report_data);
        let parts: Vec<&str> = sev_cmd.split_whitespace().collect();
        let (prog, rest) = parts
            .split_first()
            .ok_or_else(|| (2u8, "empty NODE_BOOT_SEV_CMD".to_string()))?;
        let out = Command::new(prog)
            .args(rest)
            .arg(&report_data_hex)
            .env("SEV_SNP_REPORT_DATA_HEX", &report_data_hex)
            .output()
            .map_err(|e| (2u8, format!("SEV-SNP report command failed: {e}")))?;
        if !out.status.success() {
            return Err((
                2,
                format!(
                    "SEV-SNP report command exited {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if raw.is_empty() || BASE64.decode(raw.as_bytes()).is_err() {
            return Err((
                2,
                "invalid base64 SEV-SNP report from NODE_BOOT_SEV_CMD".to_string(),
            ));
        }
        raw
    } else {
        let dev = if sev_dev.is_empty() {
            "/dev/sev-guest"
        } else {
            sev_dev.as_str()
        };
        let (raw_report, _meas) =
            fetch_attestation_report_from_dev(Path::new(dev), &report_data)
                .map_err(|e| (2u8, format!("SEV-SNP bootstrap report error: {e}")))?;
        BASE64.encode(&raw_report)
    };
    #[cfg(not(any(test, feature = "test-hooks")))]
    let sev_report_b64 = {
        let _ = (&sev_dev, &sev_cmd);
        let (raw_report, _meas) =
            fetch_attestation_report_from_dev(Path::new("/dev/sev-guest"), &report_data)
                .map_err(|e| (2u8, format!("SEV-SNP bootstrap report error: {e}")))?;
        BASE64.encode(&raw_report)
    };

    let req_body = serde_json::json!({
        "bootstrap_nonce": bootstrap_nonce,
        "x25519_public_key": guest_pub_b64,
        "sev_snp_report": sev_report_b64,
    })
    .to_string();

    let headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Accept".to_string(), "application/json".to_string()),
        (
            "User-Agent".to_string(),
            "elektrine-node-bootstrap/1".to_string(),
        ),
    ];
    let resp = http_request(
        "POST",
        &endpoint,
        &headers,
        req_body.as_bytes(),
        Duration::from_secs(20),
    )
    .map_err(|e| (1u8, format!("attested bootstrap request failed: {e}")))?;

    if (400..500).contains(&resp.status) {
        return Err((2, format!("attested bootstrap HTTP {}", resp.status)));
    }
    if !(200..300).contains(&resp.status) {
        return Err((
            1,
            format!("attested bootstrap unexpected status {}", resp.status),
        ));
    }

    let data: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| (2u8, format!("attested bootstrap invalid JSON: {e}")))?;
    let Some(obj) = data.as_object() else {
        return Err((2, "attested bootstrap response rejected".to_string()));
    };
    if obj.get("ok").and_then(Value::as_bool) == Some(false) {
        return Err((2, "attested bootstrap response rejected".to_string()));
    }

    let mut box_obj = obj;
    if box_obj.get("version").and_then(Value::as_str) != Some("node-bootstrap-box-v1") {
        for nested_key in ["encrypted_node_env", "bootstrap_box", "box", "envelope"] {
            if let Some(cand) = obj.get(nested_key).and_then(Value::as_object)
                && cand.get("version").and_then(Value::as_str) == Some("node-bootstrap-box-v1")
            {
                box_obj = cand;
                break;
            }
        }
    }
    if box_obj.get("version").and_then(Value::as_str) != Some("node-bootstrap-box-v1") {
        return Err((
            2,
            "attested bootstrap response missing node-bootstrap-box-v1 envelope".to_string(),
        ));
    }

    let str_field = |k: &str| -> Result<&str, (u8, String)> {
        box_obj
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| (2u8, format!("attested bootstrap missing box field {k}")))
    };
    let server_pub_b64 = str_field("server_x25519_public_key")?;
    let iv_b64 = str_field("nonce")?;
    let ct_b64 = str_field("ciphertext")?;
    let tag_b64 = str_field("tag")?;

    let decode_b64 = |k: &str, s: &str| -> Result<Vec<u8>, (u8, String)> {
        BASE64
            .decode(s.as_bytes())
            .map_err(|_| (2u8, format!("attested bootstrap malformed box field {k}")))
    };
    let server_pub_vec = decode_b64("server_x25519_public_key", server_pub_b64)?;
    let nonce_vec = decode_b64("nonce", iv_b64)?;
    let ciphertext = decode_b64("ciphertext", ct_b64)?;
    let tag = decode_b64("tag", tag_b64)?;

    let sig_b64 = str_field("control_plane_signature")?;
    let signed = NodeBootstrapSignedBox {
        node_id: &node_id,
        bootstrap_nonce: &bootstrap_nonce,
        server_pub_b64,
        iv_b64,
        ciphertext: &ciphertext,
        tag_b64,
    };
    verify_node_bootstrap_control_plane_signature(&pinned_cp_keys, &signed, sig_b64)
        .map_err(|e| (2u8, e))?;

    let server_pub: [u8; 32] = server_pub_vec.try_into().map_err(|_| {
        (
            2u8,
            "attested bootstrap invalid server X25519 public key".to_string(),
        )
    })?;
    if server_pub.iter().all(|&b| b == 0) {
        return Err((
            2,
            "attested bootstrap invalid server X25519 public key".to_string(),
        ));
    }
    let nonce_arr: [u8; 12] = nonce_vec.try_into().map_err(|_| {
        (
            2u8,
            "attested bootstrap invalid AES-GCM nonce/tag/ciphertext".to_string(),
        )
    })?;
    if tag.len() != 16 || ciphertext.is_empty() {
        return Err((
            2,
            "attested bootstrap invalid AES-GCM nonce/tag/ciphertext".to_string(),
        ));
    }

    let shared = x25519_diffie_hellman(&guest_sk, &server_pub).map_err(|_| {
        (
            2u8,
            "attested bootstrap rejected low-order X25519 shared secret".to_string(),
        )
    })?;

    let aad = format!("elektrine-node-bootstrap-v1:{node_id}:{bootstrap_nonce}");
    let salt = Sha256::digest(aad.as_bytes());
    let mut extract = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&salt)
        .expect("HMAC-SHA256 accepts any key length");
    extract.update(shared.as_ref());
    let prk = Zeroizing::new(extract.finalize().into_bytes());

    let mut expand = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(prk.as_slice())
        .expect("HMAC-SHA256 accepts any key length");
    expand.update(b"elektrine-node-bootstrap-env-v1\x01");
    let aes_key = Zeroizing::new(expand.finalize().into_bytes());

    let cipher = Aes256Gcm::new_from_slice(aes_key.as_slice()).map_err(|_| {
        (
            2u8,
            "attested bootstrap invalid AES-256 key length".to_string(),
        )
    })?;
    let mut ct_and_tag = Vec::with_capacity(ciphertext.len() + tag.len());
    ct_and_tag.extend_from_slice(&ciphertext);
    ct_and_tag.extend_from_slice(&tag);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &AesNonce::from(nonce_arr),
                Payload {
                    msg: &ct_and_tag,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                (
                    2u8,
                    "attested bootstrap AES-256-GCM decryption failed".to_string(),
                )
            })?,
    );

    let node_env = std::str::from_utf8(&plaintext).map_err(|_| {
        (
            2u8,
            "attested bootstrap decrypted payload is not valid UTF-8".to_string(),
        )
    })?;
    if node_env.trim().is_empty() || node_env.contains('\0') {
        return Err((
            2,
            "attested bootstrap decrypted empty or NUL node_env".to_string(),
        ));
    }
    Ok(node_env.trim_end_matches(['\r', '\n']).to_string())
}

pub fn fetch_kt_witness_pubkey(url: &str) -> Result<String, String> {
    validate_loopback_url(url)?;
    let resp = http_request("GET", url, &[], &[], Duration::from_secs(3))?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("HTTP {}", resp.status));
    }
    let data: Value =
        serde_json::from_slice(&resp.body).map_err(|e| format!("invalid JSON: {e}"))?;
    let pubkey = data
        .get("public_key_b64")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    Ok(pubkey)
}

pub fn fetch_monarch_r255_pubkey(url: &str, api_key: &str) -> Result<String, String> {
    validate_loopback_url(url)?;
    let target = url
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
        .unwrap_or("/");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .to_string();
    let mut nonce_raw = [0u8; 16];
    getrandom::fill(&mut nonce_raw).map_err(|e| format!("getrandom failed: {e}"))?;
    let nonce = HEXLOWER.encode(&nonce_raw);
    let body_hash = HEXLOWER.encode(&Sha256::digest(b""));
    let canonical = format!("GET\n{target}\n{ts}\n{nonce}\n{body_hash}");
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(api_key.as_bytes())
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(canonical.as_bytes());
    let sig = HEXLOWER.encode(&mac.finalize().into_bytes());

    let headers = vec![
        ("X-API-Key".to_string(), api_key.to_string()),
        ("X-Elektrine-Timestamp".to_string(), ts),
        ("X-Elektrine-Nonce".to_string(), nonce),
        ("X-Elektrine-Signature".to_string(), sig),
    ];
    let resp = http_request("GET", url, &headers, &[], Duration::from_secs(3))?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("HTTP {}", resp.status));
    }
    let data: Value =
        serde_json::from_slice(&resp.body).map_err(|e| format!("invalid JSON: {e}"))?;
    let pub_hex = data
        .get("monarch_r255_pubkey_hex")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if is_valid_hex64(&pub_hex) {
        Ok(pub_hex)
    } else {
        Ok(String::new())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStateFloor {
    pub min_seq: u64,
    pub state_sha256: String,
}

pub fn parse_state_floor_response(body: &[u8]) -> Result<NodeStateFloor, String> {
    let data: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid state-floor JSON: {e}"))?;
    if data.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err("state-floor response missing ok=true".to_string());
    }
    let min_seq = data
        .get("min_seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| "state-floor response missing integer min_seq".to_string())?;
    let state_sha256 = match data.get("state_sha256") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => {
            let norm = s.trim().to_ascii_lowercase();
            if norm.is_empty() {
                String::new()
            } else if is_valid_hex64(&norm) {
                norm
            } else {
                return Err("state-floor response contains invalid state_sha256".to_string());
            }
        }
        Some(_) => return Err("state-floor response has non-string state_sha256".to_string()),
    };
    Ok(NodeStateFloor {
        min_seq,
        state_sha256,
    })
}

pub fn fetch_node_state_floor(
    url: &str,
    bearer_token: &str,
    timeout_secs: u64,
) -> Result<NodeStateFloor, String> {
    validate_control_plane_url(url)?;
    let headers = vec![
        (
            "Authorization".to_string(),
            format!("Bearer {bearer_token}"),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    let resp = http_request(
        "GET",
        url,
        &headers,
        &[],
        Duration::from_secs(timeout_secs.clamp(2, 30)),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("state-floor HTTP {}", resp.status));
    }
    parse_state_floor_response(&resp.body)
}

pub fn post_json_bearer(
    url: &str,
    bearer_token: &str,
    body: &[u8],
    timeout_secs: u64,
) -> Result<(), String> {
    validate_control_plane_url(url)?;
    let headers = vec![
        (
            "Authorization".to_string(),
            format!("Bearer {bearer_token}"),
        ),
        ("Content-Type".to_string(), "application/json".to_string()),
        (
            "User-Agent".to_string(),
            "elektrine-node-bootstrap/1".to_string(),
        ),
    ];
    let resp = http_request(
        "POST",
        url,
        &headers,
        body,
        Duration::from_secs(timeout_secs),
    )?;
    if (200..300).contains(&resp.status) {
        Ok(())
    } else {
        Err(format!("HTTP {}", resp.status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_data_hashes_match_known_formulas() {
        let rd =
            compute_dedicated_node_report_data("AAAA", "Node.Example.COM.", "boot-1", "ABCDEF");
        let expected = Sha512::digest(
            b"elektrine-dedicated-node-sev-snp-v1\0AAAA\0node.example.com\0boot-1\0abcdef",
        );
        assert_eq!(rd.as_slice(), expected.as_slice());

        let brd = compute_node_bootstrap_report_data("nod_12345678", "nonce1", "pub1");
        let expected_b = Sha512::digest(b"elektrine-node-bootstrap-v1:nod_12345678:nonce1:pub1");
        assert_eq!(brd.as_slice(), expected_b.as_slice());

        // Isolation-bound v2 REPORT_DATA binds isolation_level and control_plane_admin_mode.
        let rd_v2 = compute_dedicated_node_report_data_with_isolation(
            "AAAA",
            "Node.Example.COM.",
            "boot-1",
            "ABCDEF",
            "hardware_isolated",
            "disabled",
        );
        let expected_v2 = Sha512::digest(
            b"elektrine-dedicated-node-sev-snp-v2\0AAAA\0node.example.com\0boot-1\0abcdef\0hardware_isolated\0disabled",
        );
        assert_eq!(rd_v2.as_slice(), expected_v2.as_slice());
        assert_ne!(rd_v2, rd);
    }

    #[test]
    fn uuid_v4_has_valid_format() {
        let u = generate_uuid_v4().unwrap();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
    }

    #[test]
    fn parse_state_floor_response_validates_strictly() {
        let ok = parse_state_floor_response(
            br#"{"ok":true,"min_seq":12,"state_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#,
        )
        .unwrap();
        assert_eq!(ok.min_seq, 12);
        assert_eq!(ok.state_sha256.len(), 64);

        let zero =
            parse_state_floor_response(br#"{"ok":true,"min_seq":0,"state_sha256":null}"#).unwrap();
        assert_eq!(zero.min_seq, 0);
        assert!(zero.state_sha256.is_empty());

        assert!(parse_state_floor_response(br#"{"ok":false,"min_seq":5}"#).is_err());
        assert!(
            parse_state_floor_response(br#"{"ok":true,"min_seq":5,"state_sha256":"nothex"}"#)
                .is_err()
        );
        assert!(parse_state_floor_response(br#"{"ok":true}"#).is_err());
    }

    #[test]
    fn proc_mlockall_and_rlimit_detection() {
        let tmp = std::env::temp_dir().join(format!("uki-node-proc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("101")).unwrap();
        fs::write(
            tmp.join("101/status"),
            "Name:\telektrine-edge\nVmLck:\t  4096 kB\n",
        )
        .unwrap();
        fs::write(
            tmp.join("101/limits"),
            "Limit                     Soft Limit           Hard Limit           Units\nMax core file size        0                    0                    bytes\n",
        )
        .unwrap();
        assert!(detect_managed_daemons_mlockall(&tmp));
        assert_eq!(detect_rlimit_core_zero(&tmp), "true");

        fs::write(
            tmp.join("101/status"),
            "Name:\telektrine-edge\nVmLck:\t     0 kB\n",
        )
        .unwrap();
        assert!(!detect_managed_daemons_mlockall(&tmp));

        // Standalone node-apps (Linux 15-char TASK_COMM_LEN truncation) and elektrined must be tracked.
        fs::write(
            tmp.join("101/status"),
            "Name:\telektrine-node-\nVmLck:\t  8192 kB\n",
        )
        .unwrap();
        assert!(detect_managed_daemons_mlockall(&tmp));
        fs::write(
            tmp.join("101/status"),
            "Name:\telektrined\nVmLck:\t  8192 kB\n",
        )
        .unwrap();
        assert!(detect_managed_daemons_mlockall(&tmp));

        // Missing VmLck line MUST fail closed (false).
        fs::write(
            tmp.join("101/status"),
            "Name:\telektrined\nVmRSS:\t  8192 kB\n",
        )
        .unwrap();
        assert!(!detect_managed_daemons_mlockall(&tmp));

        // Missing limits file or non-zero core limit MUST return "false".
        fs::remove_file(tmp.join("101/limits")).unwrap();
        assert_eq!(detect_rlimit_core_zero(&tmp), "false");
        fs::write(
            tmp.join("101/limits"),
            "Limit                     Soft Limit           Hard Limit           Units\nMax core file size        0                    unlimited            bytes\n",
        )
        .unwrap();
        assert_eq!(detect_rlimit_core_zero(&tmp), "false");

        // When NO managed daemons exist, NEVER fabricate "true" from /proc/self/limits!
        let empty_proc = tmp.join("empty_proc");
        fs::create_dir_all(empty_proc.join("self")).unwrap();
        fs::write(
            empty_proc.join("self/limits"),
            "Limit                     Soft Limit           Hard Limit           Units\nMax core file size        0                    0                    bytes\n",
        )
        .unwrap();
        assert!(!detect_managed_daemons_mlockall(&empty_proc));
        assert_eq!(detect_rlimit_core_zero(&empty_proc), "false");

        // Unreadable/non-existent proc root MUST fail closed ("false").
        assert!(!detect_managed_daemons_mlockall(
            &tmp.join("does_not_exist")
        ));
        assert_eq!(
            detect_rlimit_core_zero(&tmp.join("does_not_exist")),
            "false"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn runtime_invariants_fail_closed_when_meminfo_or_proc_net_unreadable() {
        let tmp = std::env::temp_dir().join(format!("uki-node-inv-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("net")).unwrap();
        let mounts_file = tmp.join("mounts");
        fs::write(
            &mounts_file,
            "tmpfs /run tmpfs rw,nosuid,nodev 0 0\n/dev/loop0 /ro squashfs ro 0 0\n",
        )
        .unwrap();
        // Missing meminfo MUST fail closed (zero_swap=false, all_passed=false), never fabricate 0 swap.
        let inv = collect_runtime_invariants_from_paths(
            mounts_file.to_str().unwrap(),
            tmp.join("missing_meminfo").to_str().unwrap(),
            tmp.join("net").to_str().unwrap(),
            tmp.to_str().unwrap(),
        )
        .unwrap();
        assert!(!inv.zero_swap);
        assert!(!inv.zero_unauthorized_outbound_sockets);
        assert!(!inv.all_passed);
        assert!(inv.verify_digest());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn node_bootstrap_control_plane_signature_verifies_and_rejects_tampering() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
        let vk = sk.verifying_key();
        let other_vk = ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32]).verifying_key();

        let signed = NodeBootstrapSignedBox {
            node_id: "nod_test123",
            bootstrap_nonce: "nonce_abc",
            server_pub_b64: "c2VydmVyX3B1Yl9iNjQ=",
            iv_b64: "aXZfYjY0",
            ciphertext: b"ciphertext-bytes",
            tag_b64: "dGFnX2I2NA==",
        };
        let payload = build_node_bootstrap_signature_payload(&signed);
        let sig_b64 = BASE64.encode(&sk.sign(payload.as_bytes()).to_bytes());

        assert!(verify_node_bootstrap_control_plane_signature(&[vk], &signed, &sig_b64).is_ok());

        // Tampered ciphertext must fail.
        let tampered = NodeBootstrapSignedBox {
            ciphertext: b"tampered-bytes",
            ..signed
        };
        assert!(verify_node_bootstrap_control_plane_signature(&[vk], &tampered, &sig_b64).is_err());

        // Wrong pinned key must fail.
        assert!(
            verify_node_bootstrap_control_plane_signature(&[other_vk], &signed, &sig_b64).is_err()
        );
    }
}
