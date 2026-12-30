use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const EDGE_SOURCE_HEADER: &str = "x-elektrine-edge-source";
pub const EDGE_SOURCE_AUTH_HEADER: &str = "x-elektrine-edge-source-auth";
pub const EDGE_LOCAL_PORT_HEADER: &str = "x-elektrine-edge-local-port";
pub const EDGE_LOCAL_PROTO_HEADER: &str = "x-elektrine-edge-local-proto";
pub const DEFAULT_SOURCE_TOKEN_EPOCH_SECS: u64 = 3_600;
pub const MIN_SOURCE_TOKEN_EPOCH_SECS: u64 = 60;
pub const MAX_SOURCE_TOKEN_EPOCH_SECS: u64 = 86_400;
const EDGE_SOURCE_AUTH_DOMAIN: &[u8] = b"elektrine-edge-source-v1:";
const EDGE_IP_HASH_DOMAIN: &[u8] = b"elektrine-edge-ip-v2\0";

/// Boot-ephemeral SEV-SNP RAM hasher that converts raw client IPs into short-lived
/// rotating opaque abuse/rate-limit tokens (matching `Elektrine.Privacy.SourceToken`
/// IPv4 /32 and IPv6 /64 normalization) and signs them for the Elektrine platform origin.
///
/// The token rotates every `epoch_secs` (default 1 hour) by mixing the current
/// Unix epoch bucket into the HMAC input, preventing cross-hour or multi-day
/// linkability at origin even on long-uptime edge nodes.
#[derive(Debug)]
pub struct EdgeSourceHasher {
    ram_key: Zeroizing<[u8; 32]>,
    site_hmac_secret: Option<Zeroizing<String>>,
    epoch_secs: u64,
}

impl EdgeSourceHasher {
    pub fn generate(site_hmac_secret: Option<Zeroizing<String>>) -> Self {
        Self::generate_with_epoch(site_hmac_secret, DEFAULT_SOURCE_TOKEN_EPOCH_SECS)
    }

    pub fn generate_with_epoch(
        site_hmac_secret: Option<Zeroizing<String>>,
        epoch_secs: u64,
    ) -> Self {
        let mut ram_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *ram_key).expect("OS CSPRNG unavailable for EdgeSourceHasher key");
        Self {
            ram_key,
            site_hmac_secret,
            epoch_secs: epoch_secs.clamp(MIN_SOURCE_TOKEN_EPOCH_SECS, MAX_SOURCE_TOKEN_EPOCH_SECS),
        }
    }

    #[cfg(test)]
    pub fn from_seed_for_test(ram_key: [u8; 32], site_hmac_secret: Option<String>) -> Self {
        Self {
            ram_key: Zeroizing::new(ram_key),
            site_hmac_secret: site_hmac_secret.map(Zeroizing::new),
            epoch_secs: DEFAULT_SOURCE_TOKEN_EPOCH_SECS,
        }
    }

    pub fn epoch_secs(&self) -> u64 {
        self.epoch_secs
    }

    pub fn hash_ip(&self, ip: IpAddr) -> String {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.hash_ip_at(ip, now_secs)
    }

    pub fn hash_ip_at(&self, ip: IpAddr, unix_secs: u64) -> String {
        let epoch = unix_secs / self.epoch_secs;
        let mut mac = Hmac::<Sha256>::new_from_slice(&*self.ram_key).expect("HMAC accepts any key");
        mac.update(EDGE_IP_HASH_DOMAIN);
        mac.update(&epoch.to_be_bytes());
        match ip {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                mac.update(&[4, octets[0], octets[1], octets[2], octets[3]]);
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    let octets = v4.octets();
                    mac.update(&[4, octets[0], octets[1], octets[2], octets[3]]);
                } else {
                    let octets = v6.octets();
                    let mut buf = [0u8; 9];
                    buf[0] = 6;
                    buf[1..9].copy_from_slice(&octets[0..8]);
                    mac.update(&buf);
                }
            }
        }
        let tag = mac.finalize().into_bytes();
        BASE64URL_NOPAD.encode(&tag[..16])
    }

    pub fn sign_source_token(&self, token: &str) -> Option<String> {
        let secret = self.site_hmac_secret.as_deref()?;
        if secret.is_empty() || token.is_empty() {
            return None;
        }
        let mut mac =
            Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
        mac.update(EDGE_SOURCE_AUTH_DOMAIN);
        mac.update(token.as_bytes());
        Some(HEXLOWER.encode(&mac.finalize().into_bytes()))
    }
}

/// Transport protocol namespace for loopback ephemeral ports in `ConnSourceMap`.
/// TCP and UDP allocate ephemeral ports from independent kernel namespaces, so
/// entries MUST be keyed by `(ConnProto, u16)` to avoid cross-protocol collisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnProto {
    Tcp,
    Udp,
}

impl ConnProto {
    pub fn from_header_value(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.starts_with("http/3") || matches!(lower.as_str(), "udp" | "quic" | "h3") {
            Some(Self::Udp)
        } else if lower.starts_with("http/1")
            || lower.starts_with("http/2")
            || matches!(lower.as_str(), "tcp" | "h1" | "h2")
        {
            Some(Self::Tcp)
        } else {
            None
        }
    }
}

/// Ephemeral in-RAM peer metadata stored for the lifetime of an active
/// SNI/QUIC-router -> local Caddy loopback socket so L7 HTTP proxy logic
/// evaluates real external client geo/ACL/suspicious classification and
/// `pow_blind_l4` admission without ever logging raw client IPs.
#[derive(Debug, Clone)]
pub struct ConnPeerInfo {
    pub source_token: String,
    pub peer_intel: Option<crate::edge_intel::PeerClassification>,
}

/// Maps local SNI/QUIC-router -> Caddy loopback `(ConnProto, ephemeral_port)` to opaque
/// `EdgeSourceHasher` tokens and ephemeral in-RAM `PeerClassification` for the lifetime
/// of each socket.
#[derive(Debug, Default)]
pub struct ConnSourceMap {
    entries: Mutex<HashMap<(ConnProto, u16), (u64, ConnPeerInfo)>>,
    next_gen: AtomicU64,
}

impl ConnSourceMap {
    pub fn register(self: &Arc<Self>, local_port: u16, token: String) -> ConnSourceGuard {
        self.register_proto(ConnProto::Tcp, local_port, token)
    }

    pub fn register_proto(
        self: &Arc<Self>,
        proto: ConnProto,
        local_port: u16,
        token: String,
    ) -> ConnSourceGuard {
        self.register_proto_with_info(
            proto,
            local_port,
            ConnPeerInfo {
                source_token: token,
                peer_intel: None,
            },
        )
    }

    pub fn register_proto_with_intel(
        self: &Arc<Self>,
        proto: ConnProto,
        local_port: u16,
        token: String,
        peer_intel: crate::edge_intel::PeerClassification,
    ) -> ConnSourceGuard {
        self.register_proto_with_info(
            proto,
            local_port,
            ConnPeerInfo {
                source_token: token,
                peer_intel: Some(peer_intel),
            },
        )
    }

    fn register_proto_with_info(
        self: &Arc<Self>,
        proto: ConnProto,
        local_port: u16,
        info: ConnPeerInfo,
    ) -> ConnSourceGuard {
        let gen_id = self.next_gen.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.entries.lock() {
            map.insert((proto, local_port), (gen_id, info));
        }
        ConnSourceGuard {
            map: Arc::clone(self),
            proto,
            local_port,
            gen_id,
        }
    }

    pub fn lookup_info_proto(&self, proto: ConnProto, local_port: u16) -> Option<ConnPeerInfo> {
        self.entries
            .lock()
            .ok()?
            .get(&(proto, local_port))
            .map(|(_, info)| info.clone())
    }

    pub fn lookup_info(&self, local_port: u16) -> Option<ConnPeerInfo> {
        let map = self.entries.lock().ok()?;
        map.get(&(ConnProto::Tcp, local_port))
            .or_else(|| map.get(&(ConnProto::Udp, local_port)))
            .map(|(_, info)| info.clone())
    }

    pub fn lookup_proto(&self, proto: ConnProto, local_port: u16) -> Option<String> {
        self.lookup_info_proto(proto, local_port)
            .map(|info| info.source_token)
    }

    pub fn lookup(&self, local_port: u16) -> Option<String> {
        self.lookup_info(local_port).map(|info| info.source_token)
    }
}

pub struct ConnSourceGuard {
    map: Arc<ConnSourceMap>,
    proto: ConnProto,
    local_port: u16,
    gen_id: u64,
}

impl Drop for ConnSourceGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.entries.lock()
            && map
                .get(&(self.proto, self.local_port))
                .is_some_and(|(id, _)| *id == self.gen_id)
        {
            map.remove(&(self.proto, self.local_port));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn normalizes_ipv4_mapped_and_ipv6_slash_64() {
        let hasher = EdgeSourceHasher::from_seed_for_test([0x11u8; 32], Some("secret".to_string()));
        let v4 = hasher.hash_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        let v4_mapped = hasher.hash_ip(IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped()));
        let v4_other = hasher.hash_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)));
        assert_eq!(v4, v4_mapped);
        assert_ne!(v4, v4_other);
        assert_eq!(v4.len(), 22);

        let v6_a = hasher.hash_ip(IpAddr::V6("2001:db8:1:2::1".parse::<Ipv6Addr>().unwrap()));
        let v6_b = hasher.hash_ip(IpAddr::V6(
            "2001:db8:1:2:ffff::9".parse::<Ipv6Addr>().unwrap(),
        ));
        let v6_c = hasher.hash_ip(IpAddr::V6("2001:db8:1:3::1".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(v6_a, v6_b);
        assert_ne!(v6_a, v6_c);
    }

    #[test]
    fn signs_token_deterministically_and_cleans_conn_map_on_drop() {
        let hasher = EdgeSourceHasher::from_seed_for_test([0x22u8; 32], Some("site-key".to_string()));
        let tok = hasher.hash_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
        let sig = hasher.sign_source_token(&tok).expect("signed");
        assert_eq!(sig.len(), 64);

        let map = Arc::new(ConnSourceMap::default());
        {
            let _guard = map.register(51234, tok.clone());
            assert_eq!(map.lookup(51234).as_deref(), Some(tok.as_str()));
        }
        assert_eq!(map.lookup(51234), None);
    }

    #[test]
    fn rotates_source_token_across_hourly_epochs() {
        let hasher = EdgeSourceHasher::from_seed_for_test([0x33u8; 32], None);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
        let t0 = hasher.hash_ip_at(ip, 1_700_000_000);
        let t0_same_hour = hasher.hash_ip_at(ip, 1_700_000_000 + 100);
        let t1_next_hour = hasher.hash_ip_at(ip, 1_700_000_000 + DEFAULT_SOURCE_TOKEN_EPOCH_SECS);
        assert_eq!(t0, t0_same_hour);
        assert_ne!(t0, t1_next_hour);
    }

    #[test]
    fn tcp_and_udp_same_port_entries_do_not_collide_or_evict_each_other() {
        let map = Arc::new(ConnSourceMap::default());
        let tcp_guard = map.register_proto(ConnProto::Tcp, 51234, "tcp-visitor".to_string());
        {
            let _udp_guard = map.register_proto(ConnProto::Udp, 51234, "udp-visitor".to_string());
            assert_eq!(
                map.lookup_proto(ConnProto::Tcp, 51234).as_deref(),
                Some("tcp-visitor")
            );
            assert_eq!(
                map.lookup_proto(ConnProto::Udp, 51234).as_deref(),
                Some("udp-visitor")
            );
        }
        // Dropping the UDP guard must never remove or corrupt the TCP entry on the same port.
        assert_eq!(
            map.lookup_proto(ConnProto::Tcp, 51234).as_deref(),
            Some("tcp-visitor")
        );
        assert_eq!(map.lookup_proto(ConnProto::Udp, 51234), None);
        drop(tcp_guard);
        assert_eq!(map.lookup_proto(ConnProto::Tcp, 51234), None);

        assert_eq!(ConnProto::from_header_value("HTTP/3.0"), Some(ConnProto::Udp));
        assert_eq!(ConnProto::from_header_value("HTTP/2.0"), Some(ConnProto::Tcp));
        assert_eq!(ConnProto::from_header_value("HTTP/1.1"), Some(ConnProto::Tcp));
    }
}
