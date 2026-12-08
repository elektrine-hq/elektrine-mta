//! RFC 9298 MASQUE `CONNECT-UDP` (`/.well-known/masque/udp/{host}/{port}/`)
//! with RFC 9297 HTTP Capsule (`DATAGRAM`, type `0x00`) framing and RFC 9000
//! QUIC variable-length integer encoding for tunneling Maid VPN UDP traffic
//! over standard HTTPS/HTTP/3 edge connections.

use std::net::SocketAddr;
use std::time::Duration;

use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

pub const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
pub const MAX_CAPSULE_PAYLOAD_BYTES: usize = 65_535;
const MASQUE_UDP_PREFIX: &str = "/.well-known/masque/udp/";

#[derive(Debug, Clone, Default)]
pub struct MasqueConfig {
    pub auth_token: Option<Zeroizing<String>>,
    pub allowed_targets: Vec<SocketAddr>,
}

impl MasqueConfig {
    pub fn from_env() -> Self {
        let auth_token = std::env::var("EDGE_MASQUE_AUTH_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        let allowed_targets = std::env::var("EDGE_MASQUE_ALLOWED_TARGETS")
            .unwrap_or_default()
            .split(',')
            .filter_map(|item| item.trim().parse::<SocketAddr>().ok())
            .collect();
        Self {
            auth_token,
            allowed_targets,
        }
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
            let Some(len) = read_varint(&mut reader).await? else {
                break;
            };
            if len as usize > MAX_CAPSULE_PAYLOAD_BYTES + 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "capsule exceeds limit",
                ));
            }
            let mut buf = vec![0u8; len as usize];
            reader.read_exact(&mut buf).await?;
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
                writer.write_all(&capsule).await?;
                writer.flush().await?;
            }
        }
        Ok::<(), std::io::Error>(())
    };

    tokio::select! {
        r1 = client_to_udp => r1,
        r2 = udp_to_client => r2,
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
        };
        assert!(cfg.is_authorized(Some("Bearer secret-masque-token")));
        assert!(!cfg.is_authorized(Some("Bearer wrong-token")));
        assert!(!cfg.is_authorized(None));
        assert!(cfg.is_target_allowed("127.0.0.1:51820".parse().unwrap()));
        assert!(!cfg.is_target_allowed("169.254.169.254:80".parse().unwrap()));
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
}
