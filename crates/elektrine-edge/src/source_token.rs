use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const EDGE_SOURCE_HEADER: &str = "x-elektrine-edge-source";
pub const EDGE_SOURCE_AUTH_HEADER: &str = "x-elektrine-edge-source-auth";
pub const EDGE_LOCAL_PORT_HEADER: &str = "x-elektrine-edge-local-port";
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

/// Maps local SNI-router -> Caddy loopback ephemeral ports to opaque
/// `EdgeSourceHasher` tokens (never raw IPs) for the lifetime of each TCP socket.
#[derive(Debug, Default)]
pub struct ConnSourceMap {
    entries: Mutex<HashMap<u16, String>>,
}

impl ConnSourceMap {
    pub fn register(self: &Arc<Self>, local_port: u16, token: String) -> ConnSourceGuard {
        if let Ok(mut map) = self.entries.lock() {
            map.insert(local_port, token);
        }
        ConnSourceGuard {
            map: Arc::clone(self),
            local_port,
        }
    }

    pub fn lookup(&self, local_port: u16) -> Option<String> {
        self.entries.lock().ok()?.get(&local_port).cloned()
    }
}

pub struct ConnSourceGuard {
    map: Arc<ConnSourceMap>,
    local_port: u16,
}

impl Drop for ConnSourceGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.entries.lock() {
            map.remove(&self.local_port);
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
}
