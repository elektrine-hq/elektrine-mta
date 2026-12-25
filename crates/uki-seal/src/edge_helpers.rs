//! Native Rust replacements for edge UKI helper scripts (`elektrine-edge-export-ech`,
//! `elektrine-edge-acme-dns`, `export-acme-leaf`, and `sync-edge-platform-tls`),
//! removing `python3` and `curl` from sealed UKIs and isolating `caddy` from untrusted
//! `elektrine-edge` runtime files.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use data_encoding::{BASE64, HEXLOWER};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::http_client::{http_request, validate_control_plane_url};

const ECH_VERSION_RFC9460: u16 = 0xFE0D;
const MAX_ECH_FILE_BYTES: u64 = 65_535;
const MAX_PEM_FILE_BYTES: u64 = 128 * 1024;
const MAX_ENV_FILE_BYTES: u64 = 64 * 1024;

fn open_dir_nofollow(path: &Path) -> Result<OwnedFd, String> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("NUL byte in path: {}", path.display()))?;
    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open dir failed on {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a freshly opened owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn openat_dir_nofollow(parent: &OwnedFd, name: &str) -> Result<OwnedFd, String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(format!("invalid directory component: {name}"));
    }
    let c_name = CString::new(name.as_bytes()).map_err(|_| "NUL in entry name".to_string())?;
    // SAFETY: `parent` is a valid open directory fd and `c_name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "openat dir failed on {name}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a freshly opened owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn read_regular_at_bounded(
    dir_fd: &OwnedFd,
    name: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(format!("invalid filename: {name}"));
    }
    let c_name = CString::new(name.as_bytes()).map_err(|_| "NUL in filename".to_string())?;
    // SAFETY: `dir_fd` is a valid open directory fd and `c_name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "openat file failed on {name}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a freshly opened owned file descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` holds a valid fd and `st` is valid writable memory.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(format!(
            "fstat failed on {name}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!("refusing non-regular file: {name}"));
    }
    if st.st_size < 0 || (st.st_size as u64) > max_bytes {
        return Err(format!("file {name} exceeds {max_bytes} byte limit"));
    }
    let mut out = Vec::with_capacity(st.st_size as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("failed reading {name}: {e}"))?;
    if (out.len() as u64) > max_bytes {
        return Err(format!("file {name} grew beyond {max_bytes} byte limit"));
    }
    Ok(out)
}

fn read_regular_path_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent dir for {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid UTF-8 filename for {}", path.display()))?;
    let dir_fd = open_dir_nofollow(parent)?;
    read_regular_at_bounded(&dir_fd, name, max_bytes)
}

fn write_atomic_owned_file(
    out_dir: &Path,
    filename: &str,
    payload: &[u8],
    dir_mode: u32,
    file_mode: u32,
    group_name: Option<&str>,
) -> Result<(), String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
    let out_dir_meta = fs::symlink_metadata(out_dir)
        .map_err(|e| format!("failed to stat {}: {e}", out_dir.display()))?;
    if out_dir_meta.file_type().is_symlink() || !out_dir_meta.is_dir() {
        return Err(format!(
            "refusing non-directory output path: {}",
            out_dir.display()
        ));
    }

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("getrandom failed: {e}"))?;
    let suffix = HEXLOWER.encode(&rand_bytes);
    let tmp_path = out_dir.join(format!(".{filename}.tmp.{suffix}"));
    let out_file = out_dir.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&out_file)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to overwrite symlink output: {}",
            out_file.display()
        ));
    }

    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = fs::OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(file_mode)
            .custom_flags(libc::O_NOFOLLOW);
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed to create {}: {e}", tmp_path.display()))?;

        let _ = fs::set_permissions(out_dir, fs::Permissions::from_mode(dir_mode));
        let fd = file.as_raw_fd();
        // SAFETY: Valid open fd owned by `file` and valid C string lookup.
        unsafe {
            if let Some(grp) = group_name
                && let Ok(c_name) = CString::new(grp)
            {
                let grp_ptr = libc::getgrnam(c_name.as_ptr());
                if !grp_ptr.is_null() {
                    let gid = (*grp_ptr).gr_gid;
                    let _ = libc::fchown(fd, u32::MAX, gid);
                    if let Ok(c_dir) = CString::new(out_dir.as_os_str().as_bytes()) {
                        let _ = libc::lchown(c_dir.as_ptr(), u32::MAX, gid);
                    }
                }
            }
            let _ = libc::fchmod(fd, file_mode as libc::mode_t);
        }
        if let Err(e) = file.write_all(payload) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to write {}: {e}", tmp_path.display()));
        }
    }

    if let Err(e) = fs::rename(&tmp_path, &out_file) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to replace {}: {e}", out_file.display()));
    }
    Ok(())
}

pub fn export_ech(ech_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let Ok(root_fd) = open_dir_nofollow(ech_dir) else {
        return Ok(());
    };
    let mut entries: Vec<(String, String, Vec<u8>)> = Vec::new();
    let mut names: Vec<String> = fs::read_dir(ech_dir)
        .map_err(|e| format!("failed to read {}: {e}", ech_dir.display()))?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();

    for name in names {
        let Ok(entry_fd) = openat_dir_nofollow(&root_fd, &name) else {
            continue;
        };
        let Ok(raw) = read_regular_at_bounded(&entry_fd, "config.bin", MAX_ECH_FILE_BYTES) else {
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
        let created = read_regular_at_bounded(&entry_fd, "meta.json", MAX_ECH_FILE_BYTES)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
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
    if let Ok(existing) = read_regular_path_bounded(&out_file, MAX_ECH_FILE_BYTES * 2)
        && existing == payload.as_bytes()
    {
        return Ok(());
    }

    write_atomic_owned_file(
        out_dir,
        "ech-config-list.b64",
        payload.as_bytes(),
        0o750,
        0o640,
        Some("elektrine"),
    )
}

/// Safely exports a public ACME leaf PEM certificate from `src_path` into a
/// root-owned directory (`out_dir`, e.g. `/run/elektrine/edge-acme`) readable
/// by group `elektrine`, without ever writing into an unprivileged-owned directory.
pub fn export_acme_leaf(src_path: &Path, out_dir: &Path) -> Result<(), String> {
    let raw = read_regular_path_bounded(src_path, MAX_PEM_FILE_BYTES)?;
    let pem = std::str::from_utf8(&raw)
        .map_err(|_| format!("ACME leaf {} is not valid UTF-8 PEM", src_path.display()))?;
    if !pem.contains("-----BEGIN CERTIFICATE-----") || !pem.contains("-----END CERTIFICATE-----") {
        return Err(format!(
            "ACME leaf {} does not contain a PEM certificate",
            src_path.display()
        ));
    }
    if pem.contains("PRIVATE KEY") {
        return Err(format!(
            "refusing to export private key material from {}",
            src_path.display()
        ));
    }
    let normalized = format!("{}\n", pem.trim());
    let out_file = out_dir.join("acme-leaf.crt");
    if let Ok(existing) = read_regular_path_bounded(&out_file, MAX_PEM_FILE_BYTES)
        && existing == normalized.as_bytes()
    {
        return Ok(());
    }
    write_atomic_owned_file(
        out_dir,
        "acme-leaf.crt",
        normalized.as_bytes(),
        0o750,
        0o644,
        Some("elektrine"),
    )
}

fn validate_platform_domain(raw_domain: &str) -> Result<String, String> {
    let domain = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        domain.as_str(),
        "elektrine.com" | "elektrine.net" | "elektrine.org"
    ) {
        Ok(domain)
    } else {
        Err(format!("invalid EDGE_PLATFORM_DOMAIN: {raw_domain}"))
    }
}

/// Deterministically renders `/run/elektrine/caddy/platform-tls.caddy` from a
/// compiled-in Rust template so `caddy.service` never parses arbitrary Caddyfile
/// directives authored by unprivileged `elektrine-edge`.
///
/// Returns `Ok(true)` if the rendered Caddy snippet changed and Caddy should reload.
pub fn sync_edge_platform_tls(
    cert_dir: &Path,
    env_path: &Path,
    out_caddy_dir: &Path,
) -> Result<bool, String> {
    let raw_domain = if env_path.exists() {
        read_env_key(env_path, "EDGE_PLATFORM_DOMAIN")?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "elektrine.com".to_string())
    } else {
        "elektrine.com".to_string()
    };
    let domain = validate_platform_domain(&raw_domain)?;

    // Check if elektrine-edge has provisioned an enclave-generated TLS pair
    // (regular files only, O_NOFOLLOW, PEM-validated). Otherwise use ACME-in-RAM.
    let enclave_pair_tag = open_dir_nofollow(cert_dir).ok().and_then(|dir_fd| {
        let cert_bytes = read_regular_at_bounded(
            &dir_fd,
            "platform-enclave.fullchain.pem",
            MAX_PEM_FILE_BYTES,
        )
        .ok()?;
        let key_bytes =
            read_regular_at_bounded(&dir_fd, "platform-enclave.key.pem", MAX_PEM_FILE_BYTES)
                .ok()?;
        let cert_str = std::str::from_utf8(&cert_bytes).ok()?;
        let key_str = std::str::from_utf8(&key_bytes).ok()?;
        if cert_str.contains("-----BEGIN CERTIFICATE-----")
            && cert_str.contains("-----END CERTIFICATE-----")
            && key_str.contains("-----BEGIN PRIVATE KEY-----")
            && key_str.contains("-----END PRIVATE KEY-----")
        {
            let tag = HEXLOWER.encode(&Sha256::digest(&cert_bytes));
            Some(tag[..16].to_string())
        } else {
            None
        }
    });

    let snippet = if let Some(cert_tag) = enclave_pair_tag {
        let cert_dir_str = cert_dir
            .to_str()
            .ok_or_else(|| "non-UTF-8 cert_dir path".to_string())?;
        if cert_dir_str.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'{' | b'}' | b'"' | b'\'')
        }) {
            return Err("disallowed characters in cert_dir path".to_string());
        }
        format!(
            "# enclave-csr-cert-sha256: {cert_tag}\n\
https://{domain}:18443, https://*.{domain}:18443 {{\n\
  bind 127.0.0.1\n\
  tls {cert_dir_str}/platform-enclave.fullchain.pem {cert_dir_str}/platform-enclave.key.pem\n\
  log {{\n\
    output discard\n\
  }}\n\
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*\n\
  respond @internal_edge 403\n\
  header {{\n\
    Alt-Svc `h3=\":443\"; ma=86400`\n\
    defer\n\
  }}\n\
  encode zstd gzip\n\
  reverse_proxy 127.0.0.1:18082 {{\n\
    header_up Host {{host}}\n\
    header_up X-Forwarded-Proto https\n\
    header_up X-Elektrine-Edge-Local-Port {{remote_port}}\n\
    header_up X-Elektrine-Edge-Local-Proto {{http.request.proto}}\n\
    header_up -X-Elektrine-Edge-Proxy\n\
    header_up -X-Elektrine-Edge-Source\n\
    header_up -X-Elektrine-Edge-Source-Auth\n\
  }}\n\
}}\n"
        )
    } else {
        format!(
            "https://{domain}:18443, https://*.{domain}:18443 {{\n\
  bind 127.0.0.1\n\
  tls {{\n\
    issuer acme {{\n\
      dir https://acme.zerossl.com/v2/DV90\n\
      email acme@{domain}\n\
      dns elektrine\n\
      propagation_delay 5s\n\
      propagation_timeout 90s\n\
    }}\n\
  }}\n\
  log {{\n\
    output discard\n\
  }}\n\
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*\n\
  respond @internal_edge 403\n\
  header {{\n\
    Alt-Svc `h3=\":443\"; ma=86400`\n\
    defer\n\
  }}\n\
  encode zstd gzip\n\
  reverse_proxy 127.0.0.1:18082 {{\n\
    header_up Host {{host}}\n\
    header_up X-Forwarded-Proto https\n\
    header_up X-Elektrine-Edge-Local-Port {{remote_port}}\n\
    header_up X-Elektrine-Edge-Local-Proto {{http.request.proto}}\n\
    header_up -X-Elektrine-Edge-Proxy\n\
    header_up -X-Elektrine-Edge-Source\n\
    header_up -X-Elektrine-Edge-Source-Auth\n\
  }}\n\
}}\n"
        )
    };

    let out_file = out_caddy_dir.join("platform-tls.caddy");
    if let Ok(existing) = read_regular_path_bounded(&out_file, MAX_PEM_FILE_BYTES)
        && existing == snippet.as_bytes()
    {
        return Ok(false);
    }

    write_atomic_owned_file(
        out_caddy_dir,
        "platform-tls.caddy",
        snippet.as_bytes(),
        0o755,
        0o644,
        None,
    )?;
    Ok(true)
}

fn read_env_key(env_path: &Path, target_key: &str) -> Result<Option<String>, String> {
    let raw = read_regular_path_bounded(env_path, MAX_ENV_FILE_BYTES)?;
    let text = String::from_utf8(raw)
        .map_err(|_| format!("non-UTF-8 env file: {}", env_path.display()))?;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(&format!("{target_key}=")) {
            let trimmed = rest.trim();
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| {
                    trimmed
                        .strip_prefix('\'')
                        .and_then(|s| s.strip_suffix('\''))
                })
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
    validate_control_plane_url(&cp_url)?;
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
        return Err(format!("ACME DNS {action} failed: HTTP {}", resp.status));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_ech_builds_rfc9460_list_sorted_newest_first_and_ignores_symlinks() {
        let dir = std::env::temp_dir().join(format!("uki-ech-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ech_dir = dir.join("ech");
        let out_dir = dir.join("out");
        let secret_dir = dir.join("secret");
        fs::create_dir_all(ech_dir.join("older")).unwrap();
        fs::create_dir_all(ech_dir.join("newer")).unwrap();
        fs::create_dir_all(&secret_dir).unwrap();

        let rec1 = vec![0xFE, 0x0D, 0x00, 0x02, 0xAA, 0xBB];
        let rec2 = vec![0xFE, 0x0D, 0x00, 0x02, 0xCC, 0xDD];
        let rec_evil = vec![0xFE, 0x0D, 0x00, 0x02, 0xEE, 0xFF];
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

        // Symlinked entry directory and symlinked config.bin must be ignored via O_NOFOLLOW.
        fs::write(secret_dir.join("config.bin"), &rec_evil).unwrap();
        std::os::unix::fs::symlink(&secret_dir, ech_dir.join("symlinked_dir")).unwrap();
        fs::create_dir_all(ech_dir.join("symlinked_file")).unwrap();
        std::os::unix::fs::symlink(
            secret_dir.join("config.bin"),
            ech_dir.join("symlinked_file/config.bin"),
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

    #[test]
    fn export_acme_leaf_rejects_symlinks_and_private_keys() {
        let dir = std::env::temp_dir().join(format!("uki-acme-leaf-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let src_dir = dir.join("src");
        let out_dir = dir.join("out");
        fs::create_dir_all(&src_dir).unwrap();

        let good_cert = src_dir.join("leaf.crt");
        fs::write(
            &good_cert,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        export_acme_leaf(&good_cert, &out_dir).unwrap();
        assert!(
            fs::read_to_string(out_dir.join("acme-leaf.crt"))
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );

        let key_file = src_dir.join("key.pem");
        fs::write(
            &key_file,
            "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        assert!(export_acme_leaf(&key_file, &out_dir).is_err());

        let link = src_dir.join("link.crt");
        std::os::unix::fs::symlink(&good_cert, &link).unwrap();
        assert!(export_acme_leaf(&link, &out_dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_edge_platform_tls_ignores_untrusted_caddyfile_and_renders_fixed_templates() {
        let dir =
            std::env::temp_dir().join(format!("uki-platform-tls-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cert_dir = dir.join("edge-certs");
        let caddy_dir = dir.join("caddy-out");
        let env_file = dir.join("edge.env");
        fs::create_dir_all(&cert_dir).unwrap();
        fs::write(&env_file, "EDGE_PLATFORM_DOMAIN=elektrine.com\n").unwrap();

        // Even if a compromised elektrine-edge plants malicious directives in platform-tls.caddy,
        // sync_edge_platform_tls ignores it completely and renders the safe ACME template.
        fs::write(
            cert_dir.join("platform-tls.caddy"),
            "https://evil.example { file_server { root /run/caddy } }\n",
        )
        .unwrap();

        assert!(sync_edge_platform_tls(&cert_dir, &env_file, &caddy_dir).unwrap());
        let acme_out = fs::read_to_string(caddy_dir.join("platform-tls.caddy")).unwrap();
        assert!(acme_out.contains("https://elektrine.com:18443, https://*.elektrine.com:18443"));
        assert!(acme_out.contains("Alt-Svc `h3=\":443\"; ma=86400`"));
        assert!(acme_out.contains("\ndefer\n"));
        assert!(acme_out.contains("dns elektrine"));
        assert!(!acme_out.contains("file_server"));
        assert!(!sync_edge_platform_tls(&cert_dir, &env_file, &caddy_dir).unwrap());

        // When valid enclave cert + key exist as regular files, switches cleanly to enclave TLS.
        fs::write(
            cert_dir.join("platform-enclave.fullchain.pem"),
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        fs::write(
            cert_dir.join("platform-enclave.key.pem"),
            "-----BEGIN PRIVATE KEY-----\nMIGE\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        assert!(sync_edge_platform_tls(&cert_dir, &env_file, &caddy_dir).unwrap());
        let enclave_out = fs::read_to_string(caddy_dir.join("platform-tls.caddy")).unwrap();
        assert!(enclave_out.contains("platform-enclave.fullchain.pem"));
        assert!(!enclave_out.contains("file_server"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn acme_dns_rejects_untrusted_control_plane_url() {
        let dir = std::env::temp_dir().join(format!("uki-acme-url-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let env_file = dir.join("acme.env");
        fs::write(
            &env_file,
            "EDGE_CONTROL_PLANE_URL=https://evil.example\nEDGE_SITE_TOKEN=secret_token_12345678\n",
        )
        .unwrap();
        let err = acme_dns("add", "_acme-challenge.elektrine.com", "val", &env_file).unwrap_err();
        assert!(err.contains("disallowed control-plane URL"));
        let _ = fs::remove_dir_all(&dir);
    }
}
