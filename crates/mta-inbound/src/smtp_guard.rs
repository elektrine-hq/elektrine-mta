use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use elektrine_core::zeroize_with_fence;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::error::AirlockError;

pub const MAX_SMTP_CMD_LINE_BYTES: usize = 4096;

pub const MAX_SMTP_DATA_LINE_BYTES: usize = 256 * 1024;

pub const SMTP_CMD_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub const SMTP_DATA_LINE_TIMEOUT: Duration = Duration::from_secs(60);

pub const SMTP_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Split-MX 2PC-TLS 1.3 executes interactive GMW rounds across two geographically
/// separated SEV-SNP hosts over WireGuard, so allow a larger handshake budget
/// (still well below RFC 5321's 300s STARTTLS timeout).
pub const SPLIT_MX_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);

const MAX_TRACKED_SUBNETS: usize = 65_536;

#[derive(Debug, PartialEq, Eq)]
pub enum SmtpLineOutcome {
    Line(usize),
    Eof,
    TooLong,
    TimedOut,
}

pub const MAX_FLOOD_REJECT_WRITERS: usize = 32;

pub fn has_bare_cr_in_cmd_line(line: &[u8]) -> bool {
    if let Some(prefix) = line.strip_suffix(b"\r\n") {
        prefix.contains(&b'\r')
    } else if let Some(prefix) = line.strip_suffix(b"\n") {
        prefix.contains(&b'\r')
    } else {
        line.contains(&b'\r')
    }
}

pub async fn read_bounded_smtp_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    buf: &mut Vec<u8>,
    max_len: usize,
    idle_timeout: Duration,
) -> Result<SmtpLineOutcome, AirlockError> {
    buf.clear();
    let read_res = tokio::time::timeout(
        idle_timeout,
        reader.take((max_len + 1) as u64).read_until(b'\n', buf),
    )
    .await;

    match read_res {
        Err(_) => {
            zeroize_with_fence(buf);
            Ok(SmtpLineOutcome::TimedOut)
        }
        Ok(Err(e)) => {
            zeroize_with_fence(buf);
            Err(AirlockError::Io(e))
        }
        Ok(Ok(0)) => {
            zeroize_with_fence(buf);
            Ok(SmtpLineOutcome::Eof)
        }
        Ok(Ok(n)) => {
            if buf.len() > max_len || (n == max_len + 1 && !buf.ends_with(b"\n")) {
                zeroize_with_fence(buf);
                Ok(SmtpLineOutcome::TooLong)
            } else {
                Ok(SmtpLineOutcome::Line(n))
            }
        }
    }
}

pub async fn accept_resilient(
    listener: &TcpListener,
) -> io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
    loop {
        match listener.accept().await {
            Ok(pair) => return Ok(pair),
            Err(e) => match e.kind() {
                io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::TimedOut
                | io::ErrorKind::WouldBlock => continue,
                _ => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

type SubnetCountMap = Arc<std::sync::Mutex<HashMap<[u8; 32], usize>>>;

pub struct SmtpFloodGuard {
    global_connections: Arc<tokio::sync::Semaphore>,
    data_streams: Arc<tokio::sync::Semaphore>,
    max_per_subnet: usize,
    enforce_loopback: bool,
    subnet_salt: Zeroizing<[u8; 32]>,
    subnet_counts: SubnetCountMap,
}

pub struct SmtpConnectionPermit {
    _global_permit: tokio::sync::OwnedSemaphorePermit,
    subnet_release: Option<(SubnetCountMap, [u8; 32])>,
}

impl Drop for SmtpConnectionPermit {
    fn drop(&mut self) {
        if let Some((ref map_mutex, key)) = self.subnet_release.take()
            && let Ok(mut map) = map_mutex.lock()
            && let Some(count) = map.get_mut(&key)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&key);
            }
        }
    }
}

impl SmtpFloodGuard {
    pub fn from_env() -> Self {
        let max_conns = parse_positive_env("ELEKTRINE_SMTP_MAX_CONNECTIONS", 256);
        let max_per_subnet = parse_positive_env("ELEKTRINE_SMTP_MAX_PER_SUBNET", 16);
        let max_data = parse_positive_env("ELEKTRINE_SMTP_MAX_CONCURRENT_DATA", 32);
        Self::new(max_conns, max_per_subnet, max_data, false)
    }

    pub fn new(
        max_connections: usize,
        max_per_subnet: usize,
        max_concurrent_data: usize,
        enforce_loopback: bool,
    ) -> Self {
        let mut salt = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut salt[..])
            .expect("OS CSPRNG unavailable for SmtpFloodGuard subnet salt");
        Self {
            global_connections: Arc::new(tokio::sync::Semaphore::new(max_connections.max(1))),
            data_streams: Arc::new(tokio::sync::Semaphore::new(max_concurrent_data.max(1))),
            max_per_subnet: max_per_subnet.max(1),
            enforce_loopback,
            subnet_salt: salt,
            subnet_counts: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn subnet_key(&self, ip: IpAddr) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.subnet_salt);
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                hasher.update(&[4, o[0], o[1], o[2]]);
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    let o = v4.octets();
                    hasher.update(&[4, o[0], o[1], o[2]]);
                } else {
                    let o = v6.octets();
                    hasher.update(&[6]);
                    hasher.update(&o[..8]);
                }
            }
        }
        *hasher.finalize().as_bytes()
    }

    pub fn try_acquire_connection(&self, remote_ip: IpAddr) -> Option<SmtpConnectionPermit> {
        let global_permit = self.global_connections.clone().try_acquire_owned().ok()?;

        if !self.enforce_loopback && remote_ip.is_loopback() {
            return Some(SmtpConnectionPermit {
                _global_permit: global_permit,
                subnet_release: None,
            });
        }

        let key = self.subnet_key(remote_ip);
        let mut map = self.subnet_counts.lock().ok()?;
        if let Some(count) = map.get_mut(&key) {
            if *count >= self.max_per_subnet {
                return None;
            }
            *count += 1;
        } else {
            if map.len() >= MAX_TRACKED_SUBNETS {
                return None;
            }
            map.insert(key, 1);
        }
        drop(map);

        Some(SmtpConnectionPermit {
            _global_permit: global_permit,
            subnet_release: Some((Arc::clone(&self.subnet_counts), key)),
        })
    }

    pub async fn acquire_data_permit(
        &self,
        wait: Duration,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        tokio::time::timeout(wait, self.data_streams.clone().acquire_owned())
            .await
            .ok()
            .and_then(Result::ok)
    }
}

fn parse_positive_env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn smtp_flood_guard_enforces_subnet_global_and_data_caps() {
        let guard = SmtpFloodGuard::new(3, 2, 1, true);
        let ip_a1: IpAddr = "203.0.113.10".parse().unwrap();
        let ip_a2: IpAddr = "203.0.113.99".parse().unwrap();
        let ip_b1: IpAddr = "198.51.100.5".parse().unwrap();
        let ip6_1: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let ip6_2: IpAddr = "2001:db8:abcd:1234::ffff".parse().unwrap();

        let p1 = guard.try_acquire_connection(ip_a1).expect("slot 1 in /24");
        let p2 = guard.try_acquire_connection(ip_a2).expect("slot 2 in /24");
        assert!(
            guard.try_acquire_connection(ip_a1).is_none(),
            "3rd connection from same /24 must be rejected"
        );

        let p3 = guard
            .try_acquire_connection(ip_b1)
            .expect("3rd global slot from distinct /24");
        assert!(
            guard.try_acquire_connection(ip6_1).is_none(),
            "4th global connection must be rejected by global cap"
        );

        drop(p1);
        drop(p2);
        drop(p3);

        let v6_a = guard.try_acquire_connection(ip6_1).expect("v6 slot 1");
        let v6_b = guard.try_acquire_connection(ip6_2).expect("v6 slot 2");
        assert!(guard.try_acquire_connection(ip6_1).is_none());
        drop(v6_a);
        assert!(guard.try_acquire_connection(ip6_1).is_some());
        drop(v6_b);

        let data_1 = guard
            .acquire_data_permit(Duration::from_millis(50))
            .await
            .expect("first DATA permit");
        assert!(
            guard
                .acquire_data_permit(Duration::from_millis(25))
                .await
                .is_none(),
            "second concurrent DATA stream must time out when cap is 1"
        );
        drop(data_1);
        assert!(
            guard
                .acquire_data_permit(Duration::from_millis(50))
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn read_bounded_smtp_line_rejects_oversized_and_stalled() {
        let oversized = vec![b'A'; MAX_SMTP_CMD_LINE_BYTES + 128];
        let mut reader = BufReader::new(&oversized[..]);
        let mut buf = Vec::new();
        let outcome = read_bounded_smtp_line(
            &mut reader,
            &mut buf,
            MAX_SMTP_CMD_LINE_BYTES,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(outcome, SmtpLineOutcome::TooLong);
        assert!(buf.is_empty());

        let (client, _server) = tokio::io::duplex(64);
        let mut slow_reader = BufReader::new(client);
        let timed_out = read_bounded_smtp_line(
            &mut slow_reader,
            &mut buf,
            MAX_SMTP_CMD_LINE_BYTES,
            Duration::from_millis(25),
        )
        .await
        .unwrap();
        assert_eq!(timed_out, SmtpLineOutcome::TimedOut);
    }

    #[test]
    fn bare_cr_command_validation_detects_smuggling() {
        assert!(!has_bare_cr_in_cmd_line(b"EHLO example.com\r\n"));
        assert!(!has_bare_cr_in_cmd_line(b"EHLO example.com\n"));
        assert!(has_bare_cr_in_cmd_line(b"EHLO foo\rMAIL FROM:<a@b>\r\n"));
        assert!(has_bare_cr_in_cmd_line(b"EHLO foo\rMAIL FROM:<a@b>\n"));
        assert!(has_bare_cr_in_cmd_line(b"EHLO foo\r"));
    }
}
