//! Safely imports static kernel WireGuard config (`wg-mesh.conf`) into
//! `systemd-networkd` `.netdev`/`.network` + key files, enforcing strict CGNAT
//! (`100.64.0.0/10`) allowlisting and rejecting hook directives (`PostUp`, etc.).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use data_encoding::BASE64;

const WG_KEY_LEN_BYTES: usize = 32;
const FORBIDDEN_HOOK_KEYS: &[&str] = &[
    "preup",
    "postup",
    "predown",
    "postdown",
    "table",
    "saveconfig",
    "fwmark",
    "dns",
    "mtu",
];
const INTERFACE_KEYS: &[&str] = &["privatekey", "address", "listenport"];
const PEER_KEYS: &[&str] = &[
    "publickey",
    "presharedkey",
    "allowedips",
    "endpoint",
    "persistentkeepalive",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
    pub persistent_keepalive: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardConfig {
    pub private_key: String,
    pub addresses: Vec<String>,
    pub listen_port: u16,
    pub peers: Vec<PeerConfig>,
}

pub fn validate_wg_key(raw: &str, label: &str) -> Result<String, String> {
    let val = raw.trim();
    if val.len() != 44 || val.contains('\n') || val.contains('\r') {
        return Err(format!("invalid WireGuard {label} format"));
    }
    let decoded = BASE64
        .decode(val.as_bytes())
        .map_err(|_| format!("invalid base64 in WireGuard {label}"))?;
    if decoded.len() != WG_KEY_LEN_BYTES || decoded.iter().all(|&b| b == 0) {
        return Err(format!("invalid WireGuard {label} length or zero key"));
    }
    Ok(val.to_string())
}

pub fn validate_cgnat_cidr(raw: &str, field_name: &str) -> Result<String, String> {
    let val = raw.trim();
    if val.is_empty() {
        return Err(format!("empty {field_name} entry"));
    }
    let (ip_str, prefix_len) = match val.split_once('/') {
        Some((ip, pfx)) => {
            let p: u8 = pfx
                .trim()
                .parse()
                .map_err(|_| format!("invalid CIDR in {field_name}: {val}"))?;
            if p > 32 {
                return Err(format!("invalid CIDR in {field_name}: {val}"));
            }
            (ip.trim(), p)
        }
        None => (val, 32),
    };
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| format!("invalid CIDR in {field_name}: {val}"))?;
    // RFC 6598 CGNAT: 100.64.0.0/10 -> top 10 bits == 01100100_01 (0x6440_0000 mask 0xFFC0_0000)
    let bits = u32::from(ip);
    let in_cgnat = (bits & 0xFFC0_0000) == 0x6440_0000 && prefix_len >= 10;
    if !in_cgnat {
        return Err(format!(
            "{field_name} CIDR {val} must be strictly within RFC 6598 CGNAT 100.64.0.0/10"
        ));
    }
    Ok(format!("{ip}/{prefix_len}"))
}

fn validate_port(raw: &str, field_name: &str) -> Result<u16, String> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid integer for {field_name}"))?;
    if port == 0 {
        return Err(format!("{field_name} out of range 1..65535"));
    }
    Ok(port)
}

fn validate_keepalive(raw: &str) -> Result<u16, String> {
    let secs: u16 = raw
        .trim()
        .parse()
        .map_err(|_| "invalid integer for PersistentKeepalive".to_string())?;
    if secs > 600 {
        return Err("PersistentKeepalive out of range 0..600".to_string());
    }
    Ok(secs)
}

fn is_valid_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub fn validate_endpoint(raw: &str) -> Result<String, String> {
    let val = raw.trim();
    if val.is_empty()
        || val.chars().any(|c| {
            c.is_whitespace() || matches!(c, '$' | '`' | '|' | ';' | '&' | '<' | '>' | '\\')
        })
    {
        return Err("invalid characters in Peer Endpoint".to_string());
    }

    if let Some(rest) = val.strip_prefix('[') {
        let (host_part, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| "invalid bracketed IPv6 Endpoint".to_string())?;
        let ip6: Ipv6Addr = host_part
            .parse()
            .map_err(|_| "invalid IPv6 address in Peer Endpoint".to_string())?;
        if ip6.is_unspecified() || ip6.is_multicast() || ip6.is_loopback() {
            return Err("disallowed IPv6 address in Peer Endpoint".to_string());
        }
        let port = validate_port(port_part, "Endpoint port")?;
        return Ok(format!("[{ip6}]:{port}"));
    }

    let (host_part, port_part) = val
        .rsplit_once(':')
        .ok_or_else(|| "Peer Endpoint must be host:port".to_string())?;
    let port = validate_port(port_part, "Endpoint port")?;

    if let Ok(ip4) = host_part.parse::<Ipv4Addr>() {
        if ip4.is_unspecified() || ip4.is_multicast() || ip4.is_loopback() {
            return Err("disallowed IPv4 address in Peer Endpoint".to_string());
        }
        return Ok(format!("{ip4}:{port}"));
    }

    if !is_valid_hostname(host_part) {
        return Err("invalid hostname in Peer Endpoint".to_string());
    }
    Ok(format!("{host_part}:{port}"))
}

pub fn parse_wireguard_config(text: &str) -> Result<WireGuardConfig, String> {
    let mut section: Option<&str> = None;
    let mut seen_iface = false;
    let mut iface_raw: BTreeMap<String, String> = BTreeMap::new();
    let mut peers_raw: Vec<BTreeMap<String, String>> = Vec::new();

    for raw_line in text.lines() {
        let no_hash = raw_line.split('#').next().unwrap_or("");
        let no_comment = no_hash.split(';').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        if no_comment.starts_with('[') && no_comment.ends_with(']') {
            let inner = no_comment[1..no_comment.len() - 1].trim();
            let lower = inner.to_ascii_lowercase();
            match lower.as_str() {
                "interface" => {
                    if seen_iface {
                        return Err("multiple [Interface] sections are not allowed".to_string());
                    }
                    seen_iface = true;
                    section = Some("interface");
                }
                "peer" => {
                    section = Some("peer");
                    peers_raw.push(BTreeMap::new());
                }
                _ => return Err(format!("unsupported section [{inner}]")),
            }
            continue;
        }

        let Some(sec) = section else {
            return Err("invalid line outside [Interface]/[Peer] section".to_string());
        };
        let (raw_key, raw_val) = no_comment
            .split_once('=')
            .ok_or_else(|| "invalid line outside [Interface]/[Peer] section".to_string())?;
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim().to_string();

        if FORBIDDEN_HOOK_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "forbidden directive {} in WireGuard config",
                raw_key.trim()
            ));
        }

        if sec == "interface" {
            if !INTERFACE_KEYS.contains(&key.as_str()) {
                return Err(format!("unknown [Interface] directive {}", raw_key.trim()));
            }
            if key == "address"
                && let Some(prev) = iface_raw.get_mut("address")
            {
                prev.push(',');
                prev.push_str(&val);
            } else {
                iface_raw.insert(key, val);
            }
        } else if let Some(cur_peer) = peers_raw.last_mut() {
            if !PEER_KEYS.contains(&key.as_str()) {
                return Err(format!("unknown [Peer] directive {}", raw_key.trim()));
            }
            if key == "allowedips"
                && let Some(prev) = cur_peer.get_mut("allowedips")
            {
                prev.push(',');
                prev.push_str(&val);
            } else {
                cur_peer.insert(key, val);
            }
        }
    }

    if !seen_iface {
        return Err("missing [Interface] section".to_string());
    }
    let priv_raw = iface_raw
        .get("privatekey")
        .ok_or_else(|| "missing [Interface] PrivateKey".to_string())?;
    let addr_raw = iface_raw
        .get("address")
        .ok_or_else(|| "missing [Interface] Address".to_string())?;

    let private_key = validate_wg_key(priv_raw, "PrivateKey")?;
    let mut addresses = Vec::new();
    for item in addr_raw.split(',') {
        if item.trim().is_empty() {
            continue;
        }
        let cidr = validate_cgnat_cidr(item, "Interface Address")?;
        if !addresses.contains(&cidr) {
            addresses.push(cidr);
        }
    }
    if addresses.is_empty() {
        return Err("no valid CGNAT Address in [Interface]".to_string());
    }

    let listen_port = match iface_raw.get("listenport") {
        Some(raw) => validate_port(raw, "ListenPort")?,
        None => 51820,
    };

    let mut peers = Vec::new();
    for raw_peer in peers_raw {
        let pub_raw = raw_peer
            .get("publickey")
            .ok_or_else(|| "missing [Peer] PublicKey".to_string())?;
        let allowed_raw = raw_peer
            .get("allowedips")
            .ok_or_else(|| "missing [Peer] AllowedIPs".to_string())?;
        let public_key = validate_wg_key(pub_raw, "Peer PublicKey")?;
        let preshared_key = match raw_peer.get("presharedkey") {
            Some(p) => Some(validate_wg_key(p, "Peer PresharedKey")?),
            None => None,
        };
        let mut allowed_ips = Vec::new();
        for item in allowed_raw.split(',') {
            if item.trim().is_empty() {
                continue;
            }
            let cidr = validate_cgnat_cidr(item, "Peer AllowedIPs")?;
            if !allowed_ips.contains(&cidr) {
                allowed_ips.push(cidr);
            }
        }
        if allowed_ips.is_empty() {
            return Err("no valid CGNAT AllowedIPs in [Peer]".to_string());
        }
        let endpoint = match raw_peer.get("endpoint") {
            Some(ep) => Some(validate_endpoint(ep)?),
            None => None,
        };
        let persistent_keepalive = match raw_peer.get("persistentkeepalive") {
            Some(k) => validate_keepalive(k)?,
            None => 25,
        };
        peers.push(PeerConfig {
            public_key,
            allowed_ips,
            preshared_key,
            endpoint,
            persistent_keepalive,
        });
    }

    if peers.is_empty() {
        return Err("at least one valid [Peer] block is required".to_string());
    }

    Ok(WireGuardConfig {
        private_key,
        addresses,
        listen_port,
        peers,
    })
}

pub fn render_netdev(
    cfg: &WireGuardConfig,
    privkey_path: &str,
    psk_paths: &BTreeMap<usize, String>,
) -> String {
    let mut lines = vec![
        "[NetDev]".to_string(),
        "Name=wg-mesh".to_string(),
        "Kind=wireguard".to_string(),
        String::new(),
        "[WireGuard]".to_string(),
        format!("ListenPort={}", cfg.listen_port),
        format!("PrivateKeyFile={privkey_path}"),
        "RouteTable=main".to_string(),
    ];
    for (idx, peer) in cfg.peers.iter().enumerate() {
        let num = idx + 1;
        lines.push(String::new());
        lines.push("[WireGuardPeer]".to_string());
        lines.push(format!("PublicKey={}", peer.public_key));
        if let Some(psk_path) = psk_paths.get(&num) {
            lines.push(format!("PresharedKeyFile={psk_path}"));
        }
        for cidr in &peer.allowed_ips {
            lines.push(format!("AllowedIPs={cidr}"));
        }
        if let Some(ref ep) = peer.endpoint {
            lines.push(format!("Endpoint={ep}"));
        }
        if peer.persistent_keepalive > 0 {
            lines.push(format!("PersistentKeepalive={}", peer.persistent_keepalive));
        }
    }
    lines.join("\n") + "\n"
}

pub fn render_network(cfg: &WireGuardConfig) -> String {
    let mut lines = vec![
        "[Match]".to_string(),
        "Name=wg-mesh".to_string(),
        String::new(),
        "[Link]".to_string(),
        "RequiredForOnline=no".to_string(),
        String::new(),
        "[Network]".to_string(),
        "ConfigureWithoutCarrier=yes".to_string(),
    ];
    for addr in &cfg.addresses {
        lines.push(format!("Address={addr}"));
    }
    lines.join("\n") + "\n"
}

#[cfg(unix)]
fn lookup_group_gid(name: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    // SAFETY: Standard POSIX getgrnam call with valid NUL-terminated C string.
    let grp_ptr = unsafe { libc::getgrnam(c_name.as_ptr()) };
    if grp_ptr.is_null() {
        None
    } else {
        // SAFETY: Checked non-null pointer returned by getgrnam.
        Some(unsafe { (*grp_ptr).gr_gid })
    }
}

#[cfg(not(unix))]
fn lookup_group_gid(_name: &str) -> Option<u32> {
    None
}

fn write_secret_file(path: &Path, content: &str, networkd_gid: Option<u32>) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let parent = path
            .parent()
            .ok_or_else(|| format!("missing parent dir for {}", path.display()))?;
        let base = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid filename for {}", path.display()))?;
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|e| format!("getrandom failed: {e}"))?;
        let mut suffix = String::with_capacity(16);
        for b in rand_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut suffix, "{b:02x}");
        }
        let tmp_path = parent.join(format!(".{base}.tmp.{suffix}"));
        let mode: u32 = if networkd_gid.is_some() { 0o640 } else { 0o600 };
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| format!("failed to open {}: {e}", tmp_path.display()))?;
        let fd = file.as_raw_fd();
        // SAFETY: `fd` is a valid open file descriptor owned by `file`.
        unsafe {
            let _ = libc::fchmod(fd, mode as libc::mode_t);
            if let Some(gid) = networkd_gid {
                let _ = libc::fchown(fd, u32::MAX, gid);
            }
        }
        if let Err(e) = file.write_all(content.as_bytes()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to write {}: {e}", path.display()));
        }
        drop(file);
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to install {}: {e}", path.display()));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = networkd_gid;
        fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))
    }
}

pub fn import_wireguard_config(
    conf_path: &Path,
    network_out_dir: &Path,
    key_out_dir: &Path,
) -> Result<bool, String> {
    use std::io::Read;
    const MAX_WG_CONF_BYTES: usize = 128 * 1024;
    if let Ok(meta) = fs::symlink_metadata(conf_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink WireGuard config: {}",
                conf_path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "WireGuard config is not a regular file: {}",
                conf_path.display()
            ));
        }
    } else {
        return Ok(false);
    }

    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = open_opts
        .open(conf_path)
        .map_err(|e| format!("failed to open {}: {e}", conf_path.display()))?;
    if !file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", conf_path.display()))?
        .is_file()
    {
        return Err(format!(
            "WireGuard config is not a regular file: {}",
            conf_path.display()
        ));
    }
    let mut raw_bytes = Vec::new();
    file.take((MAX_WG_CONF_BYTES + 1) as u64)
        .read_to_end(&mut raw_bytes)
        .map_err(|e| format!("failed to read {}: {e}", conf_path.display()))?;
    if raw_bytes.len() > MAX_WG_CONF_BYTES {
        return Err(format!(
            "WireGuard config {} exceeds maximum size ({MAX_WG_CONF_BYTES} bytes)",
            conf_path.display()
        ));
    }
    let raw_text = std::str::from_utf8(&raw_bytes)
        .map_err(|_| "WireGuard config is not valid UTF-8".to_string())?;
    let cfg = parse_wireguard_config(raw_text)?;
    let networkd_gid = lookup_group_gid("systemd-network");

    fs::create_dir_all(network_out_dir)
        .map_err(|e| format!("failed to create {}: {e}", network_out_dir.display()))?;
    fs::create_dir_all(key_out_dir)
        .map_err(|e| format!("failed to create {}: {e}", key_out_dir.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = if networkd_gid.is_some() { 0o750 } else { 0o700 };
        let _ = fs::set_permissions(key_out_dir, fs::Permissions::from_mode(dir_mode));
        if let Some(gid) = networkd_gid
            && let Ok(c_dir) = std::ffi::CString::new(key_out_dir.to_string_lossy().as_bytes())
        {
            // SAFETY: Valid C string; ignore EPERM in unprivileged tests.
            let _ = unsafe { libc::chown(c_dir.as_ptr(), u32::MAX, gid) };
        }
    }

    let privkey_path = key_out_dir.join("wg-mesh.key");
    write_secret_file(
        &privkey_path,
        &format!("{}\n", cfg.private_key),
        networkd_gid,
    )?;

    let mut psk_paths = BTreeMap::new();
    for (idx, peer) in cfg.peers.iter().enumerate() {
        let num = idx + 1;
        if let Some(ref psk) = peer.preshared_key {
            let psk_path = key_out_dir.join(format!("wg-mesh-peer-{num:02}.psk"));
            write_secret_file(&psk_path, &format!("{psk}\n"), networkd_gid)?;
            psk_paths.insert(num, psk_path.to_string_lossy().into_owned());
        }
    }

    let netdev_path = network_out_dir.join("20-elektrine-wg-mesh.netdev");
    write_secret_file(
        &netdev_path,
        &render_netdev(&cfg, &privkey_path.to_string_lossy(), &psk_paths),
        networkd_gid,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&netdev_path, fs::Permissions::from_mode(0o640));
    }

    let network_path = network_out_dir.join("20-elektrine-wg-mesh.network");
    fs::write(&network_path, render_network(&cfg))
        .map_err(|e| format!("failed to write {}: {e}", network_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&network_path, fs::Permissions::from_mode(0o644));
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_KEY_1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const VALID_KEY_2: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

    #[test]
    fn parses_valid_cgnat_wg_mesh_and_rejects_hooks_and_non_cgnat() {
        let conf = format!(
            "[Interface]\nPrivateKey = {VALID_KEY_1}\nAddress = 100.127.250.4/24\nListenPort = 51820\n\n\
             [Peer]\nPublicKey = {VALID_KEY_2}\nAllowedIPs = 100.127.250.1/32\nEndpoint = 95.173.206.45:51820\nPersistentKeepalive = 25\n"
        );
        let parsed = parse_wireguard_config(&conf).unwrap();
        assert_eq!(parsed.addresses, vec!["100.127.250.4/24"]);
        assert_eq!(parsed.peers.len(), 1);
        assert_eq!(
            parsed.peers[0].endpoint.as_deref(),
            Some("95.173.206.45:51820")
        );

        let with_hook = format!("{conf}\n[Interface]\nPostUp = /bin/sh\n");
        assert!(parse_wireguard_config(&with_hook).is_err());

        let non_cgnat = format!(
            "[Interface]\nPrivateKey = {VALID_KEY_1}\nAddress = 10.0.0.1/24\n\
             [Peer]\nPublicKey = {VALID_KEY_2}\nAllowedIPs = 100.127.250.1/32\n"
        );
        assert!(parse_wireguard_config(&non_cgnat).is_err());

        for bad_allowed in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.1/32",
            "192.168.1.5/32",
            "1.1.1.1/32",
        ] {
            let bad = format!(
                "[Interface]\nPrivateKey = {VALID_KEY_1}\nAddress = 100.127.250.2/24\n\
                 [Peer]\nPublicKey = {VALID_KEY_2}\nAllowedIPs = {bad_allowed}\n"
            );
            assert!(parse_wireguard_config(&bad).is_err(), "{bad_allowed}");
        }

        let bad_ep = format!(
            "[Interface]\nPrivateKey = {VALID_KEY_1}\nAddress = 100.127.250.2/24\n\
             [Peer]\nPublicKey = {VALID_KEY_2}\nAllowedIPs = 100.127.250.1/32\nEndpoint = evil$(id):51820\n"
        );
        assert!(parse_wireguard_config(&bad_ep).is_err());
    }

    #[test]
    fn import_wireguard_writes_netdev_network_psk_handles_missing_and_rejects_symlinks() {
        let dir = std::env::temp_dir().join(format!("uki-wg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let net_dir = dir.join("net");
        let key_dir = dir.join("keys");
        let missing = dir.join("missing.conf");
        assert!(!import_wireguard_config(&missing, &net_dir, &key_dir).unwrap());

        let psk = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
        let conf_path = dir.join("wg-mesh.conf");
        fs::write(
            &conf_path,
            format!(
                "[Interface]\nPrivateKey = {VALID_KEY_1}\nAddress = 100.127.250.2/24\nListenPort = 51820\n\
                 [Peer]\nPublicKey = {VALID_KEY_2}\nPresharedKey = {psk}\nAllowedIPs = 100.127.250.1/32\nEndpoint = 95.173.206.45:51820\nPersistentKeepalive = 25\n"
            ),
        )
        .unwrap();
        assert!(import_wireguard_config(&conf_path, &net_dir, &key_dir).unwrap());
        let netdev = fs::read_to_string(net_dir.join("20-elektrine-wg-mesh.netdev")).unwrap();
        let network = fs::read_to_string(net_dir.join("20-elektrine-wg-mesh.network")).unwrap();
        assert!(!netdev.contains(VALID_KEY_1));
        assert!(!netdev.contains(psk));
        assert!(netdev.contains("PrivateKeyFile="));
        assert!(netdev.contains("PresharedKeyFile="));
        assert!(netdev.contains("RouteTable=main"));
        assert!(network.contains("Name=wg-mesh"));
        assert!(network.contains("Address=100.127.250.2/24"));

        #[cfg(unix)]
        {
            let link = dir.join("link.conf");
            std::os::unix::fs::symlink(&conf_path, &link).unwrap();
            assert!(import_wireguard_config(&link, &net_dir, &key_dir).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
