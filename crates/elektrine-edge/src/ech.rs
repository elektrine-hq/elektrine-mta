use std::fs;

use data_encoding::BASE64;

const ECH_VERSION_DRAFT_13_RFC9460: u16 = 0xfe0d;
const ECH_KEM_DHKEM_X25519: u16 = 0x0020;

/// Validates an RFC 9460 / TLS ECH `ECHConfigList` wire encoding.
pub fn validate_ech_config_list(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let total_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if total_len == 0 || bytes.len() != 2 + total_len {
        return false;
    }

    let mut pos = 2usize;
    let end = bytes.len();
    let mut count = 0usize;

    while pos < end {
        if pos + 4 > end {
            return false;
        }
        let version = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let cfg_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        let Some(cfg_end) = pos.checked_add(cfg_len) else {
            return false;
        };
        if cfg_end > end {
            return false;
        }
        if version != ECH_VERSION_DRAFT_13_RFC9460 || !validate_ech_config_contents(&bytes[pos..cfg_end])
        {
            return false;
        }
        pos = cfg_end;
        count += 1;
    }

    count > 0 && pos == end
}

fn validate_ech_config_contents(cfg: &[u8]) -> bool {
    // config_id(1) + kem_id(2) + pk_len(2) + pk(32) + suites_len(2) + ...
    if cfg.len() < 1 + 2 + 2 + 32 + 2 + 4 + 1 + 1 + 2 {
        return false;
    }
    let mut pos = 1usize; // skip config_id

    let kem_id = u16::from_be_bytes([cfg[pos], cfg[pos + 1]]);
    pos += 2;
    if kem_id != ECH_KEM_DHKEM_X25519 {
        return false;
    }

    let pk_len = u16::from_be_bytes([cfg[pos], cfg[pos + 1]]) as usize;
    pos += 2;
    if pk_len != 32 || pos + pk_len > cfg.len() {
        return false;
    }
    pos += pk_len;

    if pos + 2 > cfg.len() {
        return false;
    }
    let suites_len = u16::from_be_bytes([cfg[pos], cfg[pos + 1]]) as usize;
    pos += 2;
    if suites_len == 0 || !suites_len.is_multiple_of(4) || pos + suites_len > cfg.len() {
        return false;
    }
    pos += suites_len;

    // maximum_name_length(1) + public_name_len(1)
    if pos + 2 > cfg.len() {
        return false;
    }
    pos += 1; // maximum_name_length
    let pub_name_len = cfg[pos] as usize;
    pos += 1;
    if pub_name_len == 0 || pos + pub_name_len > cfg.len() {
        return false;
    }
    let pub_name = &cfg[pos..pos + pub_name_len];
    if !pub_name
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    pos += pub_name_len;

    // extensions_len(2)
    if pos + 2 > cfg.len() {
        return false;
    }
    let ext_len = u16::from_be_bytes([cfg[pos], cfg[pos + 1]]) as usize;
    pos += 2;
    pos + ext_len == cfg.len()
}

/// Loads ECHConfigList base64 from `file_path` (if present and non-empty), else `env_fallback`,
/// returning `Some` only when it base64-decodes and passes `validate_ech_config_list`.
pub fn load_validated_ech_b64(file_path: Option<&str>, env_fallback: Option<&str>) -> Option<String> {
    let from_file = file_path
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let raw = from_file.or_else(|| {
        env_fallback
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    })?;

    let decoded = BASE64.decode(raw.as_bytes()).ok()?;
    if validate_ech_config_list(&decoded) {
        Some(raw)
    } else {
        None
    }
}

/// Loads a validated ECHConfigList only when ECH termination is actually active.
/// When Monarch Threshold-TLS terminates platform TLS directly without ECH
/// decryption support, this unconditionally returns `None` so the edge node
/// never attests `ech_present: true` or publishes ECH DNS records falsely.
pub fn load_active_ech_b64(
    file_path: Option<&str>,
    env_fallback: Option<&str>,
    threshold_tls_active: bool,
) -> Option<String> {
    if threshold_tls_active {
        return None;
    }
    load_validated_ech_b64(file_path, env_fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ech_config_list(version: u16, kem_id: u16, pub_name: &[u8]) -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(7); // config_id
        contents.extend_from_slice(&kem_id.to_be_bytes());
        contents.extend_from_slice(&32u16.to_be_bytes());
        contents.extend_from_slice(&[0x42u8; 32]); // X25519 key
        contents.extend_from_slice(&4u16.to_be_bytes());
        contents.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // HKDF-SHA256 + AES-128-GCM
        contents.push(64); // max name length
        contents.push(pub_name.len() as u8);
        contents.extend_from_slice(pub_name);
        contents.extend_from_slice(&0u16.to_be_bytes()); // extensions len

        let mut list = Vec::new();
        let entry_total = 4 + contents.len();
        list.extend_from_slice(&(entry_total as u16).to_be_bytes());
        list.extend_from_slice(&version.to_be_bytes());
        list.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        list.extend_from_slice(&contents);
        list
    }

    #[test]
    fn validates_rfc9460_ech_config_list_and_rejects_malformed() {
        let valid = sample_ech_config_list(0xfe0d, 0x0020, b"cloudflare-ech.com");
        assert!(validate_ech_config_list(&valid));

        let wrong_ver = sample_ech_config_list(0xfe0c, 0x0020, b"example.com");
        assert!(!validate_ech_config_list(&wrong_ver));

        let wrong_kem = sample_ech_config_list(0xfe0d, 0x0010, b"example.com");
        assert!(!validate_ech_config_list(&wrong_kem));

        let bad_name = sample_ech_config_list(0xfe0d, 0x0020, b"bad name!");
        assert!(!validate_ech_config_list(&bad_name));

        assert!(!validate_ech_config_list(&valid[..valid.len() - 1]));

        let b64 = BASE64.encode(&valid);
        assert_eq!(load_validated_ech_b64(None, Some(&b64)).as_deref(), Some(b64.as_str()));
        assert_eq!(load_validated_ech_b64(None, Some("AAAA")), None);
        assert_eq!(load_active_ech_b64(None, Some(&b64), false).as_deref(), Some(b64.as_str()));
        assert_eq!(load_active_ech_b64(None, Some(&b64), true), None);
    }
}
