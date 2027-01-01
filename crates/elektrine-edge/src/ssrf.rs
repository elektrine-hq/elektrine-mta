use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsrfError {
    ForbiddenHost,
    ForbiddenIp,
    DangerousPort,
    ResolutionFailed,
}

const FORBIDDEN_HOST_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".lan",
    ".localdomain",
];

const DANGEROUS_PORTS: &[u16] = &[
    0, 53, 69, 110, 111, 135, 137, 138, 139, 143, 161, 389, 445, 465, 514, 587, 636, 993, 995,
    1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 11211, 27017,
];

/// Returns true if `port` is a sensitive infrastructure, mail, RPC, or database port.
pub fn is_dangerous_port(port: u16) -> bool {
    (1..=25).contains(&port) || DANGEROUS_PORTS.contains(&port)
}

/// Normalizes a hostname or bracketed IPv6 literal for inspection and DNS resolution.
pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let without_brackets = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    without_brackets
        .trim_end_matches('.')
        .split('%')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Returns true if the hostname refers to localhost, metadata, or a private suffix.
pub fn is_forbidden_hostname(host: &str) -> bool {
    let norm = normalize_host(host);
    if norm.is_empty()
        || norm == "localhost"
        || norm == "metadata"
        || norm == "metadata.google.internal"
    {
        return true;
    }

    FORBIDDEN_HOST_SUFFIXES
        .iter()
        .any(|suffix| norm.ends_with(suffix))
}

/// Canonicalizes IPv4-mapped (`::ffff:a.b.c.d`) and deprecated IPv4-compatible
/// (`::a.b.c.d`) IPv6 addresses into `IpAddr::V4` so SSRF and `blocked_ips`
/// checks cannot be bypassed via IPv6 address syntax differentials.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let [a, b, c, d, e, f, g, h] = v6.segments();
            if a == 0
                && b == 0
                && c == 0
                && d == 0
                && e == 0
                && f == 0
                && !(g == 0 && (h == 0 || h == 1))
            {
                return IpAddr::V4(Ipv4Addr::new(
                    (g >> 8) as u8,
                    g as u8,
                    (h >> 8) as u8,
                    h as u8,
                ));
            }
            IpAddr::V6(v6)
        }
        other => other,
    }
}

/// Returns true if `ip` (after IPv4-mapped IPv6 canonicalization) matches any
/// entry in `blocked_ips`.
pub fn is_ip_blocked(ip: IpAddr, blocked_ips: &[IpAddr]) -> bool {
    let canon = canonicalize_ip(ip);
    blocked_ips.iter().any(|&b| canonicalize_ip(b) == canon)
}

/// Returns true if the IP address is loopback, private, CGNAT, link-local,
/// multicast, documentation, tunneling, or otherwise reserved.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 224
}

fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    let [a, b, c, d, e, f, g, h] = segs;

    // :: and ::1
    if v6.is_unspecified() || v6.is_loopback() {
        return true;
    }

    // ::ffff:0:0/96 (IPv4-mapped)
    if a == 0 && b == 0 && c == 0 && d == 0 && e == 0 && f == 0xffff {
        let embedded = Ipv4Addr::new((g >> 8) as u8, g as u8, (h >> 8) as u8, h as u8);
        return is_forbidden_ipv4(embedded);
    }

    // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated)
    if a == 0 && b == 0 && c == 0 && d == 0 && e == 0xffff && f == 0 {
        return true;
    }

    // ::w.x.y.z (deprecated IPv4-compatible)
    if a == 0 && b == 0 && c == 0 && d == 0 && e == 0 && f == 0 {
        let embedded = Ipv4Addr::new((g >> 8) as u8, g as u8, (h >> 8) as u8, h as u8);
        return is_forbidden_ipv4(embedded);
    }

    // fc00::/7 ULA
    if (a & 0xfe00) == 0xfc00 {
        return true;
    }

    // fe80::/10 link-local
    if (a & 0xffc0) == 0xfe80 {
        return true;
    }

    // fec0::/10 deprecated site-local
    if (a & 0xffc0) == 0xfec0 {
        return true;
    }

    // ff00::/8 multicast
    if (a & 0xff00) == 0xff00 {
        return true;
    }

    // 2002::/16 6to4
    if a == 0x2002 {
        return true;
    }

    // 2001::/32 Teredo & 2001:db8::/32 documentation
    if a == 0x2001 && (b == 0x0000 || b == 0x0db8) {
        return true;
    }

    // 100::/64 discard-only
    if a == 0x0100 && b == 0 && c == 0 && d == 0 {
        return true;
    }

    // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64
    if a == 0x0064 && b == 0xff9b && (c == 0 || c == 1) {
        return true;
    }

    false
}

/// Validates and resolves `host:port`, failing closed on private/special IPs,
/// dangerous ports, internal hostnames, or any IP in `blocked_ips` (e.g. edge pool IPs).
/// Returns all validated `SocketAddr`s (IPv4 preferred first, deduplicated) so callers can
/// fall back across dual-stack records while still pinning dialed IPs against DNS rebinding.
pub async fn resolve_safe_public_addrs(
    host: &str,
    port: u16,
    blocked_ips: &[IpAddr],
) -> Result<Vec<SocketAddr>, SsrfError> {
    if is_dangerous_port(port) {
        return Err(SsrfError::DangerousPort);
    }

    let norm = normalize_host(host);
    if is_forbidden_hostname(&norm) {
        return Err(SsrfError::ForbiddenHost);
    }

    if let Ok(ip) = norm.parse::<IpAddr>() {
        let canon = canonicalize_ip(ip);
        if is_forbidden_ip(canon) || is_ip_blocked(canon, blocked_ips) {
            return Err(SsrfError::ForbiddenIp);
        }
        return Ok(vec![SocketAddr::new(canon, port)]);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((norm.as_str(), port))
        .await
        .map_err(|_| SsrfError::ResolutionFailed)?
        .collect();

    if addrs.is_empty() {
        return Err(SsrfError::ResolutionFailed);
    }

    let mut canonical_addrs = Vec::with_capacity(addrs.len());
    for addr in &addrs {
        let canon = canonicalize_ip(addr.ip());
        if is_forbidden_ip(canon) || is_ip_blocked(canon, blocked_ips) {
            return Err(SsrfError::ForbiddenIp);
        }
        canonical_addrs.push(SocketAddr::new(canon, addr.port()));
    }

    let mut ordered = Vec::with_capacity(canonical_addrs.len());
    for addr in canonical_addrs.iter().copied().filter(|a| a.is_ipv4()) {
        if !ordered.contains(&addr) {
            ordered.push(addr);
        }
    }
    for addr in canonical_addrs.iter().copied().filter(|a| a.is_ipv6()) {
        if !ordered.contains(&addr) {
            ordered.push(addr);
        }
    }
    Ok(ordered)
}

/// Validates and resolves `host:port`, returning the first validated `SocketAddr`.
pub async fn resolve_safe_public_addr(
    host: &str,
    port: u16,
    blocked_ips: &[IpAddr],
) -> Result<SocketAddr, SsrfError> {
    resolve_safe_public_addrs(host, port, blocked_ips)
        .await
        .map(|addrs| addrs[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_special_and_mapped_ips() {
        let forbidden = [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0:127.0.0.1",
            "::10.0.0.1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2002::1",
            "2001::1",
            "2001:db8::1",
            "100::1",
            "64:ff9b::1",
            "64:ff9b:1::1",
        ];

        for ip_str in forbidden {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(is_forbidden_ip(ip), "expected forbidden IP: {ip_str}");
        }

        for pub_str in ["1.1.1.1", "93.184.216.34", "2606:2800:220:1::1", "::ffff:93.184.216.34"]
        {
            let ip: IpAddr = pub_str.parse().unwrap();
            assert!(!is_forbidden_ip(ip), "expected public IP: {pub_str}");
        }
    }

    #[test]
    fn checks_forbidden_hostnames_and_dangerous_ports() {
        for host in [
            "",
            "localhost",
            "LOCALHOST.",
            "api.localhost",
            "service.local",
            "db.internal",
            "nas.home.arpa",
            "router.lan",
            "box.localdomain",
            "metadata",
            "metadata.google.internal",
        ] {
            assert!(is_forbidden_hostname(host), "expected forbidden host: {host}");
        }
        assert!(!is_forbidden_hostname("origin.example.com"));

        for port in [0, 22, 25, 53, 445, 587, 3306, 5432, 6379, 6443, 27017] {
            assert!(is_dangerous_port(port), "expected dangerous port: {port}");
        }
        for port in [80, 443, 3000, 8080, 8443] {
            assert!(!is_dangerous_port(port), "expected allowed port: {port}");
        }
    }

    #[tokio::test]
    async fn resolve_safe_public_addr_blocks_private_edge_pool_and_ports() {
        let edge_ip: IpAddr = "198.51.100.50".parse().unwrap();

        assert_eq!(
            resolve_safe_public_addr("127.0.0.1", 8080, &[]).await,
            Err(SsrfError::ForbiddenIp)
        );
        assert_eq!(
            resolve_safe_public_addr("169.254.169.254", 80, &[]).await,
            Err(SsrfError::ForbiddenIp)
        );
        assert_eq!(
            resolve_safe_public_addr("[::ffff:127.0.0.1]", 443, &[]).await,
            Err(SsrfError::ForbiddenIp)
        );
        assert_eq!(
            resolve_safe_public_addr("198.51.100.50", 443, &[edge_ip]).await,
            Err(SsrfError::ForbiddenIp)
        );
        // MED-15: IPv4-mapped and IPv4-compatible IPv6 representations of a blocked
        // IPv4 edge IP must also be rejected!
        assert_eq!(
            resolve_safe_public_addr("::ffff:198.51.100.50", 443, &[edge_ip]).await,
            Err(SsrfError::ForbiddenIp)
        );
        assert_eq!(
            resolve_safe_public_addr("[::ffff:198.51.100.50]", 443, &[edge_ip]).await,
            Err(SsrfError::ForbiddenIp)
        );
        assert_eq!(
            resolve_safe_public_addr("::198.51.100.50", 443, &[edge_ip]).await,
            Err(SsrfError::ForbiddenIp)
        );
        assert_eq!(
            resolve_safe_public_addr("localhost", 8080, &[]).await,
            Err(SsrfError::ForbiddenHost)
        );
        assert_eq!(
            resolve_safe_public_addr("198.51.100.10", 22, &[]).await,
            Err(SsrfError::DangerousPort)
        );
        assert_eq!(
            resolve_safe_public_addr("198.51.100.10", 8443, &[edge_ip]).await,
            Ok("198.51.100.10:8443".parse().unwrap())
        );
    }
}
