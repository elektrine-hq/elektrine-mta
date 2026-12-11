//! Native Rust replacements for edge UKI helper scripts (`elektrine-edge-export-ech`
//! and `elektrine-edge-acme-dns`), removing `python3` and `curl` from sealed UKIs.

use std::fs;
use std::path::Path;
use std::time::Duration;

use data_encoding::BASE64;
use serde_json::Value;

use crate::http_client::http_request;

const ECH_VERSION_RFC9460: u16 = 0xFE0D;

pub fn export_ech(ech_dir: &Path, out_dir: &Path) -> Result<(), String> {
    if !ech_dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<(String, String, Vec<u8>)> = Vec::new();
    let mut names: Vec<String> = fs::read_dir(ech_dir)
        .map_err(|e| format!("failed to read {}: {e}", ech_dir.display()))?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();

    for name in names {
        let cfg_path = ech_dir.join(&name).join("config.bin");
        if !cfg_path.is_file() {
            continue;
        }
        let Ok(raw) = fs::read(&cfg_path) else {
            continue;
        };
        if raw.len() < 4 {
            continue;
        }
        let ver = u16::from_be_bytes([raw[0], raw[1]]);
        let content_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        if ver != ECH_VERSION_RFC9460 || raw.len() != 4 + content_len {
            continue;
        }
        let created = fs::read_to_string(ech_dir.join(&name).join("meta.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v.get("created").and_then(Value::as_str).map(String::from))
            .unwrap_or_default();
        entries.push((created, name, raw));
    }

    if entries.is_empty() {
        return Ok(());
    }

    entries.sort_by(|a, b| (b.0.as_str(), b.1.as_str()).cmp(&(a.0.as_str(), a.1.as_str())));
    let mut body = Vec::new();
    for (_, _, raw) in entries {
        body.extend_from_slice(&raw);
    }
    if body.is_empty() || body.len() > 65_535 {
        return Ok(());
    }

    let mut wire = Vec::with_capacity(2 + body.len());
    wire.extend_from_slice(&(body.len() as u16).to_be_bytes());
    wire.extend_from_slice(&body);
    let payload = format!("{}\n", BASE64.encode(&wire));

    let out_file = out_dir.join("ech-config-list.b64");
    if let Ok(existing) = fs::read_to_string(&out_file)
        && existing == payload
    {
        return Ok(());
    }

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
    let tmp_path = out_dir.join(format!(".ech-config-list.tmp.{}", std::process::id()));
    fs::write(&tmp_path, payload.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out_dir, fs::Permissions::from_mode(0o750));
        if let Ok(c_name) = std::ffi::CString::new("elektrine") {
            // SAFETY: Valid C string lookup.
            let grp_ptr = unsafe { libc::getgrnam(c_name.as_ptr()) };
            if !grp_ptr.is_null() {
                // SAFETY: Checked non-null pointer.
                let gid = unsafe { (*grp_ptr).gr_gid };
                if let Ok(c_tmp) = std::ffi::CString::new(tmp_path.to_string_lossy().as_bytes()) {
                    let _ = unsafe { libc::chown(c_tmp.as_ptr(), u32::MAX, gid) };
                }
            }
        }
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o640));
    }

    fs::rename(&tmp_path, &out_file)
        .map_err(|e| format!("failed to replace {}: {e}", out_file.display()))?;
    Ok(())
}

fn read_env_key(env_path: &Path, target_key: &str) -> Result<Option<String>, String> {
    let meta = fs::symlink_metadata(env_path)
        .map_err(|e| format!("missing {}: {e}", env_path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing non-regular env file: {}",
            env_path.display()
        ));
    }
    let text = fs::read_to_string(env_path)
        .map_err(|e| format!("failed to read {}: {e}", env_path.display()))?;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(&format!("{target_key}=")) {
            let trimmed = rest.trim();
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(trimmed);
            return Ok(Some(unquoted.to_string()));
        }
    }
    Ok(None)
}

pub fn acme_dns(action: &str, fqdn: &str, value: &str, env_path: &Path) -> Result<(), String> {
    let method = match action {
        "add" => "POST",
        "remove" => "DELETE",
        other => return Err(format!("Unsupported action: {other}")),
    };
    let cp_url = read_env_key(env_path, "EDGE_CONTROL_PLANE_URL")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "EDGE_CONTROL_PLANE_URL missing".to_string())?;
    let token = read_env_key(env_path, "EDGE_SITE_TOKEN")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "EDGE_SITE_TOKEN missing".to_string())?;

    let endpoint = format!("{}/_edge/site/v1/acme/txt", cp_url.trim_end_matches('/'));
    let payload = serde_json::json!({
        "domain": fqdn,
        "value": value,
    })
    .to_string();

    let headers = vec![
        ("Authorization".to_string(), format!("Bearer {token}")),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    let resp = http_request(
        method,
        &endpoint,
        &headers,
        payload.as_bytes(),
        Duration::from_secs(20),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "ACME DNS {action} failed: HTTP {}",
            resp.status
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_ech_builds_rfc9460_list_sorted_newest_first() {
        let dir = std::env::temp_dir().join(format!("uki-ech-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ech_dir = dir.join("ech");
        let out_dir = dir.join("out");
        fs::create_dir_all(ech_dir.join("older")).unwrap();
        fs::create_dir_all(ech_dir.join("newer")).unwrap();

        let rec1 = vec![0xFE, 0x0D, 0x00, 0x02, 0xAA, 0xBB];
        let rec2 = vec![0xFE, 0x0D, 0x00, 0x02, 0xCC, 0xDD];
        fs::write(ech_dir.join("older/config.bin"), &rec1).unwrap();
        fs::write(
            ech_dir.join("older/meta.json"),
            r#"{"created":"2026-12-01T00:00:00Z"}"#,
        )
        .unwrap();
        fs::write(ech_dir.join("newer/config.bin"), &rec2).unwrap();
        fs::write(
            ech_dir.join("newer/meta.json"),
            r#"{"created":"2026-12-10T00:00:00Z"}"#,
        )
        .unwrap();

        export_ech(&ech_dir, &out_dir).unwrap();
        let written = fs::read_to_string(out_dir.join("ech-config-list.b64")).unwrap();
        let decoded = BASE64.decode(written.trim().as_bytes()).unwrap();
        assert_eq!(decoded.len(), 2 + 12);
        assert_eq!(&decoded[0..2], &[0x00, 0x0C]);
        assert_eq!(&decoded[2..8], &rec2[..]);
        assert_eq!(&decoded[8..14], &rec1[..]);
        let _ = fs::remove_dir_all(&dir);
    }
}
