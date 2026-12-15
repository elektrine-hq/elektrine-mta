//! RFC 9298 MASQUE `CONNECT-UDP` (`/.well-known/masque/udp/{host}/{port}/`)
//! with RFC 9297 HTTP Capsule (`DATAGRAM`, type `0x00`) framing and RFC 9000
//! QUIC variable-length integer encoding for tunneling Maid VPN UDP traffic
//! over standard HTTPS/HTTP/3 edge connections.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use elektrine_core::hmac_sha256_slices;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

pub const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
pub const MAX_CAPSULE_PAYLOAD_BYTES: usize = 65_535;
pub const DEFAULT_MASQUE_UDP_PORT: u16 = 8444;
pub const MASQUE_UDP_PACKET_MAGIC: &[u8; 4] = b"MSQ1";
const MASQUE_UDP_PREFIX: &str = "/.well-known/masque/udp/";
const MASQUE_UDP_MAC_DOMAIN: &[u8] = b"elektrine-masque-udp-v1|";
const MAX_MASQUE_UDP_SESSIONS: usize = 1024;
pub const MASQUE_UDP_MAX_SKEW_SECS: u64 = 60;
const MAX_MASQUE_REPLAY_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, Default)]
pub struct MasqueConfig {
    pub auth_token: Option<Zeroizing<String>>,
    pub allowed_targets: Vec<SocketAddr>,
    pub listen_addr: Option<String>,
}

impl MasqueConfig {
    pub fn from_env() -> Self {
        let auth_token = std::env::var("EDGE_MASQUE_AUTH_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        let allowed_targets = parse_allowed_masque_targets(
            &std::env::var("EDGE_MASQUE_ALLOWED_TARGETS").unwrap_or_default(),
        );
        let listen_addr = std::env::var("EDGE_MASQUE_LISTEN_ADDR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            auth_token,
            allowed_targets,
            listen_addr,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.auth_token.is_some() && !self.allowed_targets.is_empty()
    }

    pub fn listen_port(&self) -> Option<u16> {
        self.listen_addr
            .as_deref()
            .and_then(|addr| addr.parse::<SocketAddr>().ok().map(|sa| sa.port()))
            .filter(|&p| p > 0)
    }

    pub fn is_authorized(&self, proxy_auth_header: Option<&str>) -> bool {
        let Some(expected) = self.auth_token.as_deref() else {
            return false;
        };
        let Some(raw) = proxy_auth_header else {
            return false;
        };
        let provided = raw
            .trim()
            .strip_prefix("Bearer ")
            .or_else(|| raw.trim().strip_prefix("bearer "))
            .unwrap_or("")
            .trim();
        !provided.is_empty() && bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
    }

    pub fn is_target_allowed(&self, target: SocketAddr) -> bool {
        self.allowed_targets.contains(&target)
    }
}

pub fn parse_allowed_masque_targets(raw: &str) -> Vec<SocketAddr> {
    raw.split(',')
        .filter_map(|item| item.trim().parse::<SocketAddr>().ok())
        .filter(|sa| is_allowed_masque_target(*sa))
        .collect()
}

fn is_allowed_masque_target(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                !mapped.is_loopback()
                    && !mapped.is_unspecified()
                    && !mapped.is_link_local()
                    && !mapped.is_multicast()
                    && !mapped.is_broadcast()
            } else {
                !v6.is_loopback()
                    && !v6.is_unspecified()
                    && !v6.is_multicast()
                    && !((v6.segments()[0] & 0xffc0) == 0xfe80)
            }
        }
    }
}

/// Parses an RFC 9298 `/.well-known/masque/udp/{target_host}/{target_port}/`
/// path into a validated `SocketAddr`.
pub fn parse_masque_udp_path(path_with_query: &str) -> Option<SocketAddr> {
    let path = path_with_query.split('?').next().unwrap_or(path_with_query);
    let rest = path.strip_prefix(MASQUE_UDP_PREFIX)?;
    let trimmed = rest.trim_end_matches('/');
    let (host_enc, port_str) = trimmed.split_once('/')?;
    if port_str.contains('/') {
        return None;
    }
    let host_clean = host_enc.replace("%3A", ":").replace("%3a", ":");
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    let ip: std::net::IpAddr = host_clean.trim_matches(|c| c == '[' || c == ']').parse().ok()?;
    Some(SocketAddr::new(ip, port))
}

/// Encodes an RFC 9000 QUIC variable-length integer (up to 2^62 - 1).
pub fn encode_varint(val: u64, out: &mut Vec<u8>) -> Result<(), &'static str> {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 62) {
        let v = val | 0xc000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err("varint exceeds 62-bit RFC 9000 range");
    }
    Ok(())
}

/// Reads an RFC 9000 QUIC variable-length integer from an async stream.
pub async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Option<u64>> {
    let mut first = [0u8; 1];
    if reader.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let prefix = first[0] >> 6;
    let first_val = u64::from(first[0] & 0x3f);
    match prefix {
        0 => Ok(Some(first_val)),
        1 => {
            let mut b = [0u8; 1];
            reader.read_exact(&mut b).await?;
            Ok(Some((first_val << 8) | u64::from(b[0])))
        }
        2 => {
            let mut b = [0u8; 3];
            reader.read_exact(&mut b).await?;
            Ok(Some(
                (first_val << 24)
                    | (u64::from(b[0]) << 16)
                    | (u64::from(b[1]) << 8)
                    | u64::from(b[2]),
            ))
        }
        _ => {
            let mut b = [0u8; 7];
            reader.read_exact(&mut b).await?;
            let mut acc = first_val;
            for byte in b {
                acc = (acc << 8) | u64::from(byte);
            }
            Ok(Some(acc))
        }
    }
}

/// Encodes an RFC 9298/9297 `DATAGRAM` capsule (type `0x00`, context ID `0x00`, payload).
pub fn encode_udp_datagram_capsule(payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    if payload.len() > MAX_CAPSULE_PAYLOAD_BYTES {
        return Err("UDP datagram exceeds maximum capsule size");
    }
    let mut out = Vec::with_capacity(payload.len() + 12);
    encode_varint(CAPSULE_TYPE_DATAGRAM, &mut out)?;
    // Capsule length = 1 byte context ID (0x00) + payload bytes
    encode_varint((1 + payload.len()) as u64, &mut out)?;
    out.push(0x00); // RFC 9298 quarter-stream context ID = 0
    out.extend_from_slice(payload);
    Ok(out)
}

/// Bridges an RFC 9297/9298 HTTP Capsule stream bidirectionally to a connected
/// UDP socket (`target`), enforcing idle timeout and maximum datagram size.
pub async fn bridge_capsule_udp_stream<S>(
    stream: S,
    target: SocketAddr,
    idle_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let udp = UdpSocket::bind(bind_addr).await?;
    udp.connect(target).await?;

    let (mut reader, mut writer) = tokio::io::split(stream);
    let udp = std::sync::Arc::new(udp);
    let udp_rx = udp.clone();

    let client_to_udp = async {
        loop {
            let capsule_type = match tokio::time::timeout(idle_timeout, read_varint(&mut reader)).await {
                Ok(Ok(Some(t))) => t,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            let len = match tokio::time::timeout(idle_timeout, read_varint(&mut reader)).await {
                Ok(Ok(Some(l))) => l,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            if len as usize > MAX_CAPSULE_PAYLOAD_BYTES + 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "capsule exceeds limit",
                ));
            }
            let mut buf = vec![0u8; len as usize];
            match tokio::time::timeout(idle_timeout, reader.read_exact(&mut buf)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
            // Per RFC 9297, unknown capsule types are silently skipped; DATAGRAM (0x00) with context ID 0 forwards to UDP.
            if capsule_type == CAPSULE_TYPE_DATAGRAM && !buf.is_empty() && buf[0] == 0x00 {
                let _ = udp.send(&buf[1..]).await?;
            }
        }
        Ok::<(), std::io::Error>(())
    };

    let udp_to_client = async {
        let mut recv_buf = vec![0u8; MAX_CAPSULE_PAYLOAD_BYTES];
        loop {
            let n = match tokio::time::timeout(idle_timeout, udp_rx.recv(&mut recv_buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            if let Ok(capsule) = encode_udp_datagram_capsule(&recv_buf[..n]) {
                let write_res = tokio::time::timeout(idle_timeout, async {
                    writer.write_all(&capsule).await?;
                    writer.flush().await
                })
                .await;
                match write_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(_) => break,
                }
            }
        }
        Ok::<(), std::io::Error>(())
    };

    tokio::select! {
        r1 = client_to_udp => r1,
        r2 = udp_to_client => r2,
    }
}

/// Decodes an RFC 9000 QUIC variable-length integer from a byte slice.
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let &first = buf.first()?;
    let prefix = first >> 6;
    let first_val = u64::from(first & 0x3f);
    match prefix {
        0 => Some((first_val, 1)),
        1 => {
            if buf.len() < 2 {
                return None;
            }
            Some(((first_val << 8) | u64::from(buf[1]), 2))
        }
        2 => {
            if buf.len() < 4 {
                return None;
            }
            let val = (first_val << 24)
                | (u64::from(buf[1]) << 16)
                | (u64::from(buf[2]) << 8)
                | u64::from(buf[3]);
            Some((val, 4))
        }
        _ => {
            if buf.len() < 8 {
                return None;
            }
            let mut acc = first_val;
            for &b in &buf[1..8] {
                acc = (acc << 8) | u64::from(b);
            }
            Some((acc, 8))
        }
    }
}

/// Decodes a single RFC 9297/9298 `DATAGRAM` capsule (`type=0x00`, `context_id=0x00`)
/// from a complete datagram slice, returning the inner UDP payload.
pub fn decode_udp_datagram_capsule(buf: &[u8]) -> Option<&[u8]> {
    let (capsule_type, n1) = decode_varint(buf)?;
    if capsule_type != CAPSULE_TYPE_DATAGRAM {
        return None;
    }
    let (len, n2) = decode_varint(&buf[n1..])?;
    let body_start = n1 + n2;
    let len_usize = usize::try_from(len).ok()?;
    if len_usize == 0 || len_usize > MAX_CAPSULE_PAYLOAD_BYTES + 1 {
        return None;
    }
    let body_end = body_start.checked_add(len_usize)?;
    if body_end != buf.len() || buf[body_start] != 0x00 {
        return None;
    }
    Some(&buf[body_start + 1..body_end])
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Default)]
pub struct MasqueReplayCache {
    seen: HashMap<[u8; 32], u64>,
}

impl MasqueReplayCache {
    pub fn check_and_insert(&mut self, mac: [u8; 32], now_secs: u64) -> bool {
        if self.seen.contains_key(&mac) {
            return false;
        }
        if self.seen.len() >= MAX_MASQUE_REPLAY_ENTRIES {
            self.seen
                .retain(|_, ts| now_secs.abs_diff(*ts) <= MASQUE_UDP_MAX_SKEW_SECS);
            if self.seen.len() >= MAX_MASQUE_REPLAY_ENTRIES {
                return false;
            }
        }
        self.seen.insert(mac, now_secs);
        true
    }
}

/// Encodes an authenticated direct-UDP MASQUE datagram packet carrying an
/// RFC 9297/9298 `DATAGRAM` capsule for `target`, bound to a Unix timestamp and
/// random 64-bit packet ID, authenticated via HMAC-SHA256 under `auth_token`.
pub fn encode_masque_udp_packet(
    auth_token: &str,
    target: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let mut id_bytes = [0u8; 8];
    getrandom::fill(&mut id_bytes).map_err(|_| "OS CSPRNG unavailable for MASQUE packet id")?;
    encode_masque_udp_packet_at(
        auth_token,
        target,
        payload,
        unix_now_secs(),
        u64::from_be_bytes(id_bytes),
    )
}

/// Deterministic helper for encoding a direct-UDP MASQUE datagram packet with
/// explicit `timestamp_secs` and `packet_id`.
pub fn encode_masque_udp_packet_at(
    auth_token: &str,
    target: SocketAddr,
    payload: &[u8],
    timestamp_secs: u64,
    packet_id: u64,
) -> Result<Vec<u8>, &'static str> {
    if auth_token.is_empty() {
        return Err("MASQUE auth token must not be empty");
    }
    let capsule = encode_udp_datagram_capsule(payload)?;
    let mut addr_hdr = Vec::with_capacity(19);
    match target.ip() {
        IpAddr::V4(v4) => {
            addr_hdr.push(1u8);
            addr_hdr.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            addr_hdr.push(2u8);
            addr_hdr.extend_from_slice(&v6.octets());
        }
    }
    addr_hdr.extend_from_slice(&target.port().to_be_bytes());
    let ts_bytes = timestamp_secs.to_be_bytes();
    let id_bytes = packet_id.to_be_bytes();
    let mac = hmac_sha256_slices(
        auth_token.as_bytes(),
        &[MASQUE_UDP_MAC_DOMAIN, &addr_hdr, &ts_bytes, &id_bytes, &capsule],
    );

    let mut out = Vec::with_capacity(4 + addr_hdr.len() + 16 + 32 + capsule.len());
    out.extend_from_slice(MASQUE_UDP_PACKET_MAGIC);
    out.extend_from_slice(&addr_hdr);
    out.extend_from_slice(&ts_bytes);
    out.extend_from_slice(&id_bytes);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&capsule);
    Ok(out)
}

/// Verifies and decodes an authenticated direct-UDP MASQUE datagram packet,
/// enforcing timestamp freshness (`+/- 60s`), constant-time HMAC-SHA256
/// authentication, and `allowed_targets`.
pub fn decode_masque_udp_packet<'a>(
    cfg: &MasqueConfig,
    packet: &'a [u8],
) -> Option<(SocketAddr, &'a [u8])> {
    decode_masque_udp_packet_checked(cfg, packet, unix_now_secs(), None)
}

/// Verifies and decodes an authenticated direct-UDP MASQUE datagram packet with
/// explicit `now_secs` and optional fail-closed replay cache.
pub fn decode_masque_udp_packet_checked<'a>(
    cfg: &MasqueConfig,
    packet: &'a [u8],
    now_secs: u64,
    replay_cache: Option<&mut MasqueReplayCache>,
) -> Option<(SocketAddr, &'a [u8])> {
    let expected_token = cfg.auth_token.as_deref()?;
    if expected_token.is_empty() || packet.len() < 4 + 7 + 16 + 32 + 3 {
        return None;
    }
    if &packet[0..4] != MASQUE_UDP_PACKET_MAGIC {
        return None;
    }
    let addr_type = packet[4];
    let (ip, addr_hdr_len) = match addr_type {
        1 => {
            if packet.len() < 4 + 7 + 16 + 32 {
                return None;
            }
            let octets: [u8; 4] = packet[5..9].try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(octets)), 7usize)
        }
        2 => {
            if packet.len() < 4 + 19 + 16 + 32 {
                return None;
            }
            let octets: [u8; 16] = packet[5..21].try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(octets)), 19usize)
        }
        _ => return None,
    };
    let port_off = 4 + addr_hdr_len - 2;
    let port = u16::from_be_bytes([packet[port_off], packet[port_off + 1]]);
    if port == 0 {
        return None;
    }
    let target = SocketAddr::new(ip, port);
    if !cfg.is_target_allowed(target) {
        return None;
    }

    let addr_hdr = &packet[4..4 + addr_hdr_len];
    let ts_off = 4 + addr_hdr_len;
    let ts_bytes: [u8; 8] = packet[ts_off..ts_off + 8].try_into().ok()?;
    let id_bytes: [u8; 8] = packet[ts_off + 8..ts_off + 16].try_into().ok()?;
    let ts_secs = u64::from_be_bytes(ts_bytes);
    if now_secs.abs_diff(ts_secs) > MASQUE_UDP_MAX_SKEW_SECS {
        return None;
    }

    let mac_off = ts_off + 16;
    let provided_mac: [u8; 32] = packet[mac_off..mac_off + 32].try_into().ok()?;
    let capsule = &packet[mac_off + 32..];
    let expected_mac = hmac_sha256_slices(
        expected_token.as_bytes(),
        &[MASQUE_UDP_MAC_DOMAIN, addr_hdr, &ts_bytes, &id_bytes, capsule],
    );
    if !bool::from(provided_mac.ct_eq(&expected_mac)) {
        return None;
    }
    let payload = decode_udp_datagram_capsule(capsule)?;
    if let Some(cache) = replay_cache
        && !cache.check_and_insert(expected_mac, now_secs)
    {
        return None;
    }
    Some((target, payload))
}

struct MasqueUdpSession {
    upstream: Arc<UdpSocket>,
    last_active: Arc<Mutex<Instant>>,
}

/// Serves direct UDP MASQUE capsule forwarding on a dedicated UDP socket
/// (e.g. `0.0.0.0:8444`), avoiding HTTP/1.1 proxy bottlenecks while enforcing
/// constant-time HMAC authentication, strict target allowlisting, and bounded
/// per-session idle timeouts. Unauthenticated packets are silently dropped.
pub async fn serve_masque_udp_listener(
    socket: UdpSocket,
    cfg: Arc<MasqueConfig>,
    idle_timeout: Duration,
) -> std::io::Result<()> {
    let listener = Arc::new(socket);
    let sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), MasqueUdpSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut replay_cache = MasqueReplayCache::default();
    let mut recv_buf = vec![0u8; MAX_CAPSULE_PAYLOAD_BYTES + 128];

    loop {
        let (n, client_addr) = listener.recv_from(&mut recv_buf).await?;
        let Some((target, payload)) = decode_masque_udp_packet_checked(
            &cfg,
            &recv_buf[..n],
            unix_now_secs(),
            Some(&mut replay_cache),
        ) else {
            continue;
        };

        let existing = {
            let guard = sessions.lock().await;
            guard
                .get(&(client_addr, target))
                .map(|s| (Arc::clone(&s.upstream), Arc::clone(&s.last_active)))
        };

        if let Some((upstream, last_active)) = existing {
            *last_active.lock().await = Instant::now();
            let _ = upstream.send(payload).await;
            continue;
        }

        // Evict stale sessions before creating a new upstream NAT binding.
        {
            let now = Instant::now();
            let mut guard = sessions.lock().await;
            let mut stale_keys = Vec::new();
            for (k, sess) in guard.iter() {
                if let Ok(ts) = sess.last_active.try_lock()
                    && now.saturating_duration_since(*ts) >= idle_timeout
                {
                    stale_keys.push(*k);
                }
            }
            for k in stale_keys {
                guard.remove(&k);
            }
            if guard.len() >= MAX_MASQUE_UDP_SESSIONS {
                continue;
            }
        }

        let bind_addr = if target.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(upstream_raw) = UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if upstream_raw.connect(target).await.is_err() {
            continue;
        }
        let upstream = Arc::new(upstream_raw);
        let last_active = Arc::new(Mutex::new(Instant::now()));

        {
            let mut guard = sessions.lock().await;
            if guard.len() >= MAX_MASQUE_UDP_SESSIONS {
                continue;
            }
            guard.insert(
                (client_addr, target),
                MasqueUdpSession {
                    upstream: Arc::clone(&upstream),
                    last_active: Arc::clone(&last_active),
                },
            );
        }

        let _ = upstream.send(payload).await;

        let listener_tx = Arc::clone(&listener);
        let sessions_ref = Arc::clone(&sessions);
        let cfg_ref = Arc::clone(&cfg);
        let upstream_rx = Arc::clone(&upstream);
        tokio::spawn(async move {
            let mut reply_buf = vec![0u8; MAX_CAPSULE_PAYLOAD_BYTES];
            while let Ok(Ok(rn)) =
                tokio::time::timeout(idle_timeout, upstream_rx.recv(&mut reply_buf)).await
            {
                *last_active.lock().await = Instant::now();
                if let Some(tok) = cfg_ref.auth_token.as_deref()
                    && let Ok(frame) =
                        encode_masque_udp_packet(tok, target, &reply_buf[..rn])
                {
                    let _ = listener_tx.send_to(&frame, client_addr).await;
                }
            }
            sessions_ref.lock().await.remove(&(client_addr, target));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc9298_masque_udp_paths_and_enforces_auth_and_allowlist() {
        assert_eq!(
            parse_masque_udp_path("/.well-known/masque/udp/100.127.250.2/51820/"),
            Some("100.127.250.2:51820".parse().unwrap())
        );
        assert_eq!(
            parse_masque_udp_path("/.well-known/masque/udp/2001%3Adb8%3A%3A1/51821/"),
            Some("[2001:db8::1]:51821".parse().unwrap())
        );
        assert_eq!(parse_masque_udp_path("/.well-known/masque/udp/100.127.250.2/0/"), None);
        assert_eq!(parse_masque_udp_path("/other/path"), None);

        let cfg = MasqueConfig {
            auth_token: Some(Zeroizing::new("secret-masque-token".to_string())),
            allowed_targets: vec!["127.0.0.1:51820".parse().unwrap()],
            listen_addr: Some("0.0.0.0:8444".to_string()),
        };
        assert!(cfg.is_enabled());
        assert_eq!(cfg.listen_port(), Some(8444));
        assert!(cfg.is_authorized(Some("Bearer secret-masque-token")));
        assert!(!cfg.is_authorized(Some("Bearer wrong-token")));
        assert!(!cfg.is_authorized(None));
        assert!(cfg.is_target_allowed("127.0.0.1:51820".parse().unwrap()));
        assert!(!cfg.is_target_allowed("169.254.169.254:80".parse().unwrap()));

        // Env parser rejects loopback, link-local, unspecified, and port 0 targets.
        let parsed = parse_allowed_masque_targets(
            "100.127.250.2:51820, 127.0.0.1:18081, [::1]:8090, 169.254.169.254:80, 0.0.0.0:51820, 100.127.250.2:0",
        );
        assert_eq!(parsed, vec!["100.127.250.2:51820".parse().unwrap()]);
    }

    #[tokio::test]
    async fn bridges_rfc9297_datagram_capsules_to_live_udp_echo_server() {
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = echo_udp.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = echo_udp.send_to(&reply, peer).await;
            }
        });

        let (mut client, server) = tokio::io::duplex(4096);
        let bridge_handle = tokio::spawn(bridge_capsule_udp_stream(
            server,
            target,
            Duration::from_secs(2),
        ));

        let req_capsule = encode_udp_datagram_capsule(b"wireguard-hello").unwrap();
        client.write_all(&req_capsule).await.unwrap();
        client.flush().await.unwrap();

        let cap_type = read_varint(&mut client).await.unwrap().unwrap();
        let cap_len = read_varint(&mut client).await.unwrap().unwrap() as usize;
        let mut payload = vec![0u8; cap_len];
        client.read_exact(&mut payload).await.unwrap();

        assert_eq!(cap_type, CAPSULE_TYPE_DATAGRAM);
        assert_eq!(payload[0], 0x00); // context ID 0
        assert_eq!(&payload[1..], b"echo:wireguard-hello");

        drop(client);
        let _ = bridge_handle.await;
    }

    #[tokio::test]
    async fn direct_udp_masque_listener_authenticates_forwards_and_drops_unauthorized() {
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = echo_udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await {
                let mut reply = b"direct:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = echo_udp.send_to(&reply, peer).await;
            }
        });

        let masque_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let masque_addr = masque_sock.local_addr().unwrap();
        let cfg = Arc::new(MasqueConfig {
            auth_token: Some(Zeroizing::new("direct-masque-secret".to_string())),
            allowed_targets: vec![target],
            listen_addr: Some(masque_addr.to_string()),
        });
        let cfg_verify = Arc::clone(&cfg);
        let server_task = tokio::spawn(serve_masque_udp_listener(
            masque_sock,
            cfg,
            Duration::from_secs(2),
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Wrong auth token must be silently dropped
        let bad_pkt = encode_masque_udp_packet("wrong-token", target, b"nope").unwrap();
        client.send_to(&bad_pkt, masque_addr).await.unwrap();

        // Disallowed target must be silently dropped
        let bad_target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let bad_target_pkt =
            encode_masque_udp_packet("direct-masque-secret", bad_target, b"ssrf").unwrap();
        client.send_to(&bad_target_pkt, masque_addr).await.unwrap();

        // Valid authenticated capsule packet forwards and returns authenticated reply
        let ok_pkt = encode_masque_udp_packet("direct-masque-secret", target, b"wg-init").unwrap();
        client.send_to(&ok_pkt, masque_addr).await.unwrap();

        let mut resp_buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp_buf))
            .await
            .expect("masque reply timeout")
            .unwrap();
        let (resp_target, resp_payload) =
            decode_masque_udp_packet(&cfg_verify, &resp_buf[..n]).expect("valid reply packet");
        assert_eq!(resp_target, target);
        assert_eq!(resp_payload, b"direct:wg-init");

        server_task.abort();
    }

    #[test]
    fn direct_udp_masque_rejects_stale_and_replayed_packets() {
        let target: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let cfg = MasqueConfig {
            auth_token: Some(Zeroizing::new("direct-masque-secret".to_string())),
            allowed_targets: vec![target],
            listen_addr: None,
        };
        let now = 1_780_000_000u64;
        let mut cache = MasqueReplayCache::default();

        // Stale packet (> 60s old) rejected.
        let stale = encode_masque_udp_packet_at(
            "direct-masque-secret",
            target,
            b"old",
            now - MASQUE_UDP_MAX_SKEW_SECS - 1,
            1,
        )
        .unwrap();
        assert!(decode_masque_udp_packet_checked(&cfg, &stale, now, Some(&mut cache)).is_none());

        // Fresh packet accepted once, replayed copy rejected.
        let fresh =
            encode_masque_udp_packet_at("direct-masque-secret", target, b"hello", now, 42).unwrap();
        let (t, p) = decode_masque_udp_packet_checked(&cfg, &fresh, now, Some(&mut cache))
            .expect("fresh packet accepted");
        assert_eq!(t, target);
        assert_eq!(p, b"hello");
        assert!(decode_masque_udp_packet_checked(&cfg, &fresh, now, Some(&mut cache)).is_none());
    }

    #[tokio::test]
    async fn bridge_capsule_times_out_mid_capsule_stalled_stream() {
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = echo_udp.local_addr().unwrap();
        let (mut client, server) = tokio::io::duplex(256);

        // Send capsule type (0x00) and length (10), then stall before sending payload.
        client.write_all(&[0x00, 10]).await.unwrap();
        client.flush().await.unwrap();

        let res = tokio::time::timeout(
            Duration::from_secs(2),
            bridge_capsule_udp_stream(server, target, Duration::from_millis(80)),
        )
        .await;
        assert!(res.is_ok(), "mid-capsule stall must terminate on idle timeout");
        drop(client);
    }
}
